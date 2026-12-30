"""Private keys, certificates and raw signature operations."""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, NoReturn, Self

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import CertificatePublicKeyTypes
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)
from cryptography.x509.oid import NameOID

from .errors import ConfigurationError, SignatureError

PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
PublicKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey
_Digest = Callable[[], hashes.HashAlgorithm]

MIN_RSA_BITS: Final = 2048
MIN_EC_BITS: Final = 256

_MORE: Final = "http://www.w3.org/2001/04/xmldsig-more#"
_MORE_2007: Final = "http://www.w3.org/2007/05/xmldsig-more#"

RSA_SHA256: Final = f"{_MORE}rsa-sha256"
ECDSA_SHA256: Final = f"{_MORE}ecdsa-sha256"

_RSA_PKCS1: Final[dict[str, _Digest]] = {
    RSA_SHA256: hashes.SHA256,
    f"{_MORE}rsa-sha384": hashes.SHA384,
    f"{_MORE}rsa-sha512": hashes.SHA512,
}
_RSA_PSS: Final[dict[str, _Digest]] = {
    f"{_MORE_2007}sha256-rsa-MGF1": hashes.SHA256,
    f"{_MORE_2007}sha384-rsa-MGF1": hashes.SHA384,
    f"{_MORE_2007}sha512-rsa-MGF1": hashes.SHA512,
}
_ECDSA: Final[dict[str, _Digest]] = {
    ECDSA_SHA256: hashes.SHA256,
    f"{_MORE}ecdsa-sha384": hashes.SHA384,
    f"{_MORE}ecdsa-sha512": hashes.SHA512,
}
RSA_ALGORITHMS: Final = frozenset({*_RSA_PKCS1, *_RSA_PSS})
ECDSA_ALGORITHMS: Final = frozenset(_ECDSA)
SIGNATURE_ALGORITHMS: Final = RSA_ALGORITHMS | ECDSA_ALGORITHMS
"""Accepted signature algorithms. SHA-1, DSA and HMAC are deliberately absent."""


def check_public_key(key: object) -> PublicKey:
    """Return the key if its type and size are acceptable for signatures."""
    if isinstance(key, rsa.RSAPublicKey) and key.key_size >= MIN_RSA_BITS:
        return key
    if isinstance(key, ec.EllipticCurvePublicKey) and key.key_size >= MIN_EC_BITS:
        return key
    msg = f"keys must be RSA of at least {MIN_RSA_BITS} bits or ECDSA of at least {MIN_EC_BITS}"
    raise ConfigurationError(msg)


def sign_bytes(key: PrivateKey, algorithm: str, data: bytes) -> bytes:
    """Sign data with an algorithm identified by its XML Signature URI."""
    if isinstance(key, rsa.RSAPrivateKey) and algorithm in _RSA_PKCS1:
        return key.sign(data, padding.PKCS1v15(), _RSA_PKCS1[algorithm]())
    if isinstance(key, rsa.RSAPrivateKey) and algorithm in _RSA_PSS:
        digest = _RSA_PSS[algorithm]()
        return key.sign(data, _pss(digest), digest)
    if isinstance(key, ec.EllipticCurvePrivateKey) and algorithm in _ECDSA:
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(_ECDSA[algorithm]())))
        size = (key.key_size + 7) // 8
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")
    msg = f"signature algorithm {algorithm} does not match the configured key"
    raise ConfigurationError(msg)


def verify_bytes(key: PublicKey, algorithm: str, data: bytes, signature: bytes) -> None:
    """Verify a signature made by :func:`sign_bytes` or raise SignatureError."""
    try:
        if isinstance(key, rsa.RSAPublicKey) and algorithm in _RSA_PKCS1:
            key.verify(signature, data, padding.PKCS1v15(), _RSA_PKCS1[algorithm]())
        elif isinstance(key, rsa.RSAPublicKey) and algorithm in _RSA_PSS:
            digest = _RSA_PSS[algorithm]()
            key.verify(signature, data, _pss(digest), digest)
        elif isinstance(key, ec.EllipticCurvePublicKey) and algorithm in _ECDSA:
            size = (key.key_size + 7) // 8
            # A wrong length is caught here, because the halves would otherwise be misread.
            _check_length(signature, 2 * size)
            r, s = (int.from_bytes(half, "big") for half in (signature[:size], signature[size:]))
            key.verify(encode_dss_signature(r, s), data, ec.ECDSA(_ECDSA[algorithm]()))
        else:
            _reject_algorithm(algorithm)
    except InvalidSignature as exc:
        msg = "signature does not match"
        raise SignatureError(msg) from exc


def _reject_algorithm(algorithm: str) -> NoReturn:
    msg = f"signature algorithm {algorithm!r} is not acceptable for this key"
    raise SignatureError(msg)


def _check_length(signature: bytes, expected: int) -> None:
    if len(signature) != expected:
        msg = f"expected a signature of {expected} bytes but received {len(signature)}"
        raise SignatureError(msg)


def _pss(digest: hashes.HashAlgorithm) -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)


@dataclass(frozen=True, slots=True)
class KeyPair:
    """A private key and the certificate that publishes its public half in SP metadata.

    SAML treats the certificate purely as a container for the key, so it is normally self-signed
    and long-lived. It is unrelated to the site's TLS certificate.
    """

    private_key: PrivateKey = field(repr=False)
    certificate: x509.Certificate

    def __post_init__(self) -> None:
        """Reject weak keys and certificates that belong to a different key."""
        public = check_public_key(self.private_key.public_key())
        certified = self.certificate.public_key()
        if _spki(public) != _spki(certified):
            msg = "the certificate does not belong to the private key"
            raise ConfigurationError(msg)

    @classmethod
    def from_pem(
        cls, private_key: str | bytes, certificate: str | bytes, *, password: bytes | None = None
    ) -> Self:
        """Load a key pair from PEM text."""
        try:
            key = load_pem_private_key(_to_bytes(private_key), password)
            cert = x509.load_pem_x509_certificate(_to_bytes(certificate))
        except (ValueError, TypeError) as exc:
            msg = f"could not load the key pair: {exc}"
            raise ConfigurationError(msg) from exc
        if not isinstance(key, rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey):
            msg = "SAML keys must be RSA or ECDSA"
            raise ConfigurationError(msg)
        return cls(key, cert)

    @classmethod
    def from_files(
        cls, private_key: str | Path, certificate: str | Path, *, password: bytes | None = None
    ) -> Self:
        """Load a key pair from two PEM files."""
        return cls.from_pem(
            Path(private_key).read_bytes(), Path(certificate).read_bytes(), password=password
        )

    @classmethod
    def generate(
        cls, common_name: str, *, bits: int = 3072, valid_for: timedelta = timedelta(days=3650)
    ) -> Self:
        """Create a new RSA key and self-signed certificate."""
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        now = datetime.now(UTC)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + valid_for)
            .sign(key, hashes.SHA256())
        )
        return cls(key, certificate)

    @property
    def signature_algorithm(self) -> str:
        """The SHA-256 signature algorithm that fits the key type."""
        return RSA_SHA256 if isinstance(self.private_key, rsa.RSAPrivateKey) else ECDSA_SHA256

    @property
    def can_decrypt(self) -> bool:
        """Whether the key can receive encrypted assertions, which requires RSA."""
        return isinstance(self.private_key, rsa.RSAPrivateKey)


def _to_bytes(value: str | bytes) -> bytes:
    return value.encode() if isinstance(value, str) else value


def _spki(key: CertificatePublicKeyTypes) -> bytes:
    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
