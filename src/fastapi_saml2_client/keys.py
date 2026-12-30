"""Private keys, certificates and raw signature operations."""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, NoReturn, Self

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import CertificatePublicKeyTypes
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_private_key,
)
from cryptography.x509.oid import NameOID

from .errors import ConfigurationError, SignatureError

MLDSAPrivateKey = mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey
MLDSAPublicKey = mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey
PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | MLDSAPrivateKey
PublicKey = rsa.RSAPublicKey | ec.EllipticCurvePublicKey | MLDSAPublicKey
_Digest = Callable[[], hashes.HashAlgorithm]

MIN_RSA_BITS: Final = 2048
MIN_EC_BITS: Final = 256

_MORE: Final = "http://www.w3.org/2001/04/xmldsig-more#"
_MORE_2007: Final = "http://www.w3.org/2007/05/xmldsig-more#"
_MORE_2026: Final = "http://www.w3.org/2026/08/xmldsig-more#"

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
# Post-quantum signatures, with the names from draft-eastlake-rfc9231bis-xmlsec-uris (3.3.15).
_ML_DSA: Final[dict[str, tuple[type, type]]] = {
    f"{_MORE_2026}ml-dsa-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    f"{_MORE_2026}ml-dsa-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    f"{_MORE_2026}ml-dsa-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}
SIGNATURE_ALGORITHMS: Final = frozenset({*_RSA_PKCS1, *_RSA_PSS, *_ECDSA, *_ML_DSA})
"""Accepted signature algorithms. SHA-1, DSA and HMAC are deliberately absent."""


def check_public_key(key: object) -> PublicKey:
    """Return the key if its type and size are acceptable for signatures."""
    if isinstance(key, rsa.RSAPublicKey) and key.key_size >= MIN_RSA_BITS:
        return key
    if isinstance(key, ec.EllipticCurvePublicKey) and key.key_size >= MIN_EC_BITS:
        return key
    if isinstance(key, MLDSAPublicKey):
        return key
    msg = (
        f"keys must be RSA of at least {MIN_RSA_BITS} bits, ECDSA of at least {MIN_EC_BITS} "
        "or ML-DSA"
    )
    raise ConfigurationError(msg)


def sign_bytes(key: PrivateKey, algorithm: str, data: bytes) -> bytes:
    """Sign data with an algorithm identified by its XML Signature URI."""
    if isinstance(key, rsa.RSAPrivateKey) and algorithm in _RSA_PKCS1:
        return key.sign(data, padding.PKCS1v15(), _RSA_PKCS1[algorithm]())
    if isinstance(key, rsa.RSAPrivateKey) and algorithm in _RSA_PSS:
        digest = _RSA_PSS[algorithm]()
        return key.sign(data, _pss(digest), digest)
    if isinstance(key, ec.EllipticCurvePrivateKey) and algorithm in _ECDSA:
        # The specification leaves the encoding open. Java, and with it Shibboleth and Keycloak,
        # only knows this one.
        return key.sign(data, ec.ECDSA(_ECDSA[algorithm]()))
    if isinstance(key, MLDSAPrivateKey) and isinstance(key, _ML_DSA.get(algorithm, ())):
        return key.sign(data)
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
            if len(signature) == 2 * size:
                # Others use the encoding of XML signatures, which is just the two numbers.
                halves = signature[:size], signature[size:]
                signature = encode_dss_signature(*(int.from_bytes(half, "big") for half in halves))
            key.verify(signature, data, ec.ECDSA(_ECDSA[algorithm]()))
        elif isinstance(key, MLDSAPublicKey) and isinstance(key, _ML_DSA.get(algorithm, ())):
            key.verify(signature, data)
        else:
            _reject_algorithm(algorithm)
    except InvalidSignature as exc:
        msg = "signature does not match"
        raise SignatureError(msg) from exc


def _reject_algorithm(algorithm: str) -> NoReturn:
    msg = f"signature algorithm {algorithm!r} is not acceptable for this key"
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
        except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
            msg = f"could not load the key pair: {exc}"
            raise ConfigurationError(msg) from exc
        if not isinstance(key, PrivateKey):
            msg = "SAML keys must be RSA, ECDSA or ML-DSA"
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
        """The signature algorithm that fits the key type, with SHA-256 if it needs a hash."""
        for algorithm, types in _ML_DSA.items():
            if isinstance(self.private_key, types):
                return algorithm
        return RSA_SHA256 if isinstance(self.private_key, rsa.RSAPrivateKey) else ECDSA_SHA256

    @property
    def can_decrypt(self) -> bool:
        """Whether the key can receive encrypted assertions, which requires RSA."""
        return isinstance(self.private_key, rsa.RSAPrivateKey)


def _to_bytes(value: str | bytes) -> bytes:
    return value.encode() if isinstance(value, str) else value


def _spki(key: CertificatePublicKeyTypes) -> bytes:
    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
