from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import CanonicalizationMethod, SignatureMethod, XMLSigner

from fastapi_saml2_client import ConfigurationError, KeyPair, SignatureError
from fastapi_saml2_client.keys import ECDSA_SHA256, SIGNATURE_ALGORITHMS, sign_bytes, verify_bytes
from fastapi_saml2_client.signature import sign_element, verify_element

HASHED = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


def certificate(key, *, days: int = 1) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    start = datetime(2020, 1, 1, tzinfo=UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=days))
        .sign(key, hashes.SHA256() if isinstance(key, HASHED) else None)
    )


C14N = CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0


def pem(key, password: bytes | None = None) -> bytes:
    encryption = BestAvailableEncryption(password) if password else NoEncryption()
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, encryption)


RSA = rsa.generate_private_key(65537, 2048)
KEYS = {
    "rsa": RSA,
    **{
        curve.name: ec.generate_private_key(curve)
        for curve in (ec.SECP256R1(), ec.SECP384R1(), ec.SECP521R1())
    },
    "ml-dsa-44": mldsa.MLDSA44PrivateKey.generate(),
    "ml-dsa-65": mldsa.MLDSA65PrivateKey.generate(),
    "ml-dsa-87": mldsa.MLDSA87PrivateKey.generate(),
}


@pytest.mark.parametrize("name", KEYS)
@pytest.mark.parametrize("algorithm", sorted(SIGNATURE_ALGORITHMS))
def test_every_algorithm(name, algorithm):
    key = KEYS[name]
    family = "ecdsa" if name.startswith("secp") else name
    if family not in algorithm:
        with pytest.raises(ConfigurationError, match="does not match"):
            sign_bytes(key, algorithm, b"data")
        with pytest.raises(SignatureError, match="not acceptable"):
            verify_bytes(key.public_key(), algorithm, b"data", b"")
        return
    signature = sign_bytes(key, algorithm, b"data")
    verify_bytes(key.public_key(), algorithm, b"data", signature)
    for data, bad in ((b"other", signature), (b"data", signature[:-1])):
        with pytest.raises(SignatureError):
            verify_bytes(key.public_key(), algorithm, data, bad)


def test_ecdsa_encodings():
    """Java and OpenSSL use DER where XML signatures have two plain numbers."""
    key, data = KEYS["secp256r1"], b"data"
    key.public_key().verify(sign_bytes(key, ECDSA_SHA256, data), data, ec.ECDSA(hashes.SHA256()))
    der = key.sign(data, ec.ECDSA(hashes.SHA256()))
    verify_bytes(key.public_key(), ECDSA_SHA256, data, der)
    plain = b"".join(number.to_bytes(32, "big") for number in decode_dss_signature(der))
    verify_bytes(key.public_key(), ECDSA_SHA256, data, plain)
    with pytest.raises(SignatureError, match="does not match"):
        verify_bytes(key.public_key(), ECDSA_SHA256, data, plain[::-1])


def test_ml_dsa_signature_from_libxmlsec():
    """Made with xmlsec1 1.3.14 and an OpenSSL key, so that we don't only test against ourselves."""
    files = Path(__file__).parent / "ml-dsa"
    cert = x509.load_pem_x509_certificate((files / "certificate.pem").read_bytes())
    text = (files / "signed-by-libxmlsec.xml").read_text()
    assert verify_element(etree.fromstring(text), [cert]).get("ID") == "_logout"
    with pytest.raises(SignatureError):
        verify_element(etree.fromstring(text.replace("albert@", "admin@")), [cert])


def test_ml_dsa_signature_for_another_purpose():
    key = KEYS["ml-dsa-65"]
    message = etree.fromstring('<a ID="_1" xmlns="urn:x">text</a>')
    signed = XMLSigner(
        signature_algorithm=SignatureMethod.ML_DSA_65, c14n_algorithm=C14N, signature_context=b"tls"
    ).sign(message, key=key, cert=[certificate(key)], reference_uri="#_1", id_attribute="ID")
    with pytest.raises(SignatureError, match="does not match the expected signature context"):
        verify_element(signed, [certificate(key)])


@pytest.mark.parametrize("name", KEYS)
def test_expired_certificates_still_carry_usable_keys(name):
    """Certificates in SAML metadata only transport keys, and expiry has no meaning there."""
    pair = KeyPair(KEYS[name], certificate(KEYS[name]))
    message = etree.fromstring('<a ID="_1" xmlns="urn:x">text</a>')
    signed = sign_element(message, pair, pair.signature_algorithm)
    assert verify_element(signed, [pair.certificate]).text == "text"
    assert pair.can_decrypt == (name == "rsa")


def test_loading(tmp_path):
    cert = certificate(RSA).public_bytes(Encoding.PEM)
    (tmp_path / "key").write_bytes(pem(RSA, b"secret"))
    (tmp_path / "cert").write_bytes(cert)
    pair = KeyPair.from_files(tmp_path / "key", tmp_path / "cert", password=b"secret")
    assert pair.private_key.private_numbers() == RSA.private_numbers()
    assert KeyPair.from_pem(pem(RSA).decode(), cert.decode()).certificate == pair.certificate
    with pytest.raises(ConfigurationError, match="could not load"):
        KeyPair.from_files(tmp_path / "key", tmp_path / "cert")


@pytest.mark.parametrize(
    ("key", "cert_key", "error"),
    [
        (RSA, KEYS["secp256r1"], "does not belong"),
        (RSA, rsa.generate_private_key(65537, 2048), "does not belong"),
        (rsa.generate_private_key(65537, 1024), None, "at least 2048 bits"),  # noqa: S505
        (ec.generate_private_key(ec.SECP224R1()), None, "at least 256"),
        (ed25519.Ed25519PrivateKey.generate(), None, "must be RSA, ECDSA or ML-DSA"),
    ],
)
def test_unsuitable_keys(key, cert_key, error):
    cert = certificate(cert_key or key).public_bytes(Encoding.PEM)
    with pytest.raises(ConfigurationError, match=error):
        KeyPair.from_pem(pem(key), cert)


def test_weak_provider_key_is_refused():
    """The provider chose this key, so the check has to happen when verifying as well."""
    weak = rsa.generate_private_key(65537, 1024)  # noqa: S505
    pair = object.__new__(KeyPair)
    object.__setattr__(pair, "private_key", RSA)
    object.__setattr__(pair, "certificate", certificate(RSA))
    signed = sign_element(etree.fromstring('<a ID="_1"/>'), pair, pair.signature_algorithm)
    with pytest.raises(SignatureError, match="at least 2048 bits"):
        verify_element(signed, [certificate(weak)])
