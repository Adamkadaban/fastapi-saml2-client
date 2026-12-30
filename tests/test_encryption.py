import base64
import copy
from dataclasses import dataclass

import pytest
import xmlsec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hypothesis import given, settings
from hypothesis import strategies as st
from idp import NS, encrypt
from lxml import etree

from fastapi_saml2_client import KeyPair
from fastapi_saml2_client.encryption import decrypt_element, supported_encryption_methods
from fastapi_saml2_client.errors import DecryptionError, MalformedMessageError, SAMLError

SECRET = etree.fromstring('<a xmlns="urn:x">secret</a>')
XENC = "http://www.w3.org/2001/04/xmlenc#"
XENC11 = "http://www.w3.org/2009/xmlenc11#"
KEY = KeyPair.generate("sp", bits=2048)


def decrypt(wrapper, *keys, allow_cbc=False, max_bytes=10_000):
    return decrypt_element(wrapper, keys or (KEY,), allow_cbc=allow_cbc, max_bytes=max_bytes)


@pytest.mark.parametrize(
    ("method", "bits"),
    [
        (xmlsec.Transform.AES128_GCM, 128),
        (xmlsec.Transform.AES192_GCM, 192),
        (xmlsec.Transform.AES256_GCM, 256),
    ],
)
@pytest.mark.parametrize("sibling_key", [False, True])
def test_gcm(method, bits, sibling_key):
    wrapper = encrypt(SECRET, KEY, method=method, key_bits=bits, sibling_key=sibling_key)
    assert decrypt(wrapper).text == "secret"


@pytest.mark.parametrize(
    ("method", "bits"),
    [
        (xmlsec.Transform.AES128, 128),
        (xmlsec.Transform.AES192, 192),
        (xmlsec.Transform.AES256, 256),
    ],
)
def test_cbc_is_opt_in(method, bits):
    wrapper = encrypt(SECRET, KEY, method=method, key_bits=bits)
    with pytest.raises(DecryptionError, match="allow_cbc_encryption"):
        decrypt(wrapper)
    assert decrypt(wrapper, allow_cbc=True).text == "secret"


@dataclass
class OAEP:
    algorithm: str = f"{XENC11}rsa-oaep"
    digest: str | None = None
    mgf: str | None = None
    label: bytes | None = None

    def wrap(self, digest, mgf):
        """Encrypt by hand, for combinations that python-xmlsec cannot produce."""
        key, nonce = AESGCM.generate_key(256), b"n" * 12
        ciphertext = nonce + AESGCM(key).encrypt(nonce, etree.tostring(SECRET), None)
        wrapped = KEY.certificate.public_key().encrypt(
            key, padding.OAEP(mgf=padding.MGF1(mgf), algorithm=digest, label=self.label)
        )
        b64 = lambda data: base64.b64encode(data).decode()  # noqa: E731
        options = ""
        if self.label is not None:
            options += f"<xenc:OAEPparams>{b64(self.label)}</xenc:OAEPparams>"
        if self.digest:
            options += f'<ds:DigestMethod Algorithm="{self.digest}"/>'
        if self.mgf:
            options += f'<xenc11:MGF xmlns:xenc11="{XENC11}" Algorithm="{self.mgf}"/>'
        return etree.fromstring(
            f'<w xmlns:xenc="{NS["xenc"]}" xmlns:ds="{NS["ds"]}"><xenc:EncryptedData>'
            f'<xenc:EncryptionMethod Algorithm="{XENC11}aes256-gcm"/><ds:KeyInfo>'
            f'<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{self.algorithm}">{options}'
            f"</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>{b64(wrapped)}"
            "</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"
            f"<xenc:CipherData><xenc:CipherValue>{b64(ciphertext)}</xenc:CipherValue>"
            "</xenc:CipherData></xenc:EncryptedData></w>"
        )


@pytest.mark.parametrize(
    ("oaep", "digest", "mgf"),
    [
        (OAEP(), hashes.SHA1(), hashes.SHA1()),
        (OAEP(digest=f"{XENC}sha256"), hashes.SHA256(), hashes.SHA1()),
        (
            OAEP(digest=f"{XENC}sha256", mgf=f"{XENC11}mgf1sha256"),
            hashes.SHA256(),
            hashes.SHA256(),
        ),
        (
            OAEP(digest=f"{XENC}sha512", mgf=f"{XENC11}mgf1sha384", label=b"label"),
            hashes.SHA512(),
            hashes.SHA384(),
        ),
        # rsa-oaep-mgf1p always uses SHA-1 for its mask, whatever an MGF element says.
        (
            OAEP(algorithm=f"{XENC}rsa-oaep-mgf1p", mgf=f"{XENC11}mgf1sha256"),
            hashes.SHA1(),
            hashes.SHA1(),
        ),
    ],
)
def test_oaep_parameters(oaep, digest, mgf):
    assert decrypt(oaep.wrap(digest, mgf)).text == "secret"


def test_unknown_oaep_digest():
    wrapper = OAEP(digest="urn:md5").wrap(hashes.SHA1(), hashes.SHA1())
    with pytest.raises(DecryptionError, match="urn:md5"):
        decrypt(wrapper)


def test_pkcs1_key_transport_is_never_accepted():
    wrapper = encrypt(SECRET, KEY, transport=xmlsec.Transform.RSA_PKCS1)
    with pytest.raises(DecryptionError, match="rsa-1_5"):
        decrypt(wrapper)


def test_unknown_block_cipher():
    wrapper = encrypt(SECRET, KEY, method=xmlsec.Transform.DES3, key_bits=192)
    with pytest.raises(DecryptionError, match="tripledes"):
        decrypt(wrapper, allow_cbc=True)


def test_old_and_new_keys_work_during_rotation(other_key):
    assert decrypt(encrypt(SECRET, KEY), other_key, KEY).text == "secret"
    assert decrypt(encrypt(SECRET, other_key), KEY, other_key).text == "secret"


def test_right_key_among_several_recipients(other_key):
    wrapper = encrypt(SECRET, KEY)
    info = wrapper.find(".//ds:KeyInfo", NS)
    info.insert(0, copy.deepcopy(encrypt(SECRET, other_key).find(".//xenc:EncryptedKey", NS)))
    assert decrypt(wrapper).text == "secret"


def test_content_key_of_the_wrong_length():
    wrapper = encrypt(SECRET, KEY, method=xmlsec.Transform.AES128_GCM, key_bits=128)
    wrapper.find(".//xenc:EncryptionMethod", NS).set("Algorithm", f"{XENC11}aes256-gcm")
    with pytest.raises(DecryptionError, match="no configured key"):
        decrypt(wrapper)


def test_number_of_encrypted_keys_is_limited():
    """Every one of them costs an RSA operation before anything is authenticated."""
    wrapper = encrypt(SECRET, KEY)
    info = wrapper.find(".//ds:KeyInfo", NS)
    key = info.find("xenc:EncryptedKey", NS)
    for _ in range(3):
        info.append(copy.deepcopy(key))
    assert decrypt(wrapper).text == "secret"
    wrapper.append(copy.deepcopy(key))
    with pytest.raises(DecryptionError, match="more than 4 encrypted keys"):
        decrypt(wrapper)


def test_no_encrypted_key():
    wrapper = encrypt(SECRET, KEY)
    data = wrapper.find("xenc:EncryptedData", NS)
    data.remove(data.find("ds:KeyInfo", NS))
    with pytest.raises(DecryptionError, match="no configured key"):
        decrypt(wrapper)


def test_decrypted_size_is_limited():
    with pytest.raises(DecryptionError):
        decrypt(encrypt(SECRET, KEY), max_bytes=5)


def test_invalid_base64():
    wrapper = encrypt(SECRET, KEY)
    wrapper.findall(".//xenc:CipherValue", NS)[-1].text = "!!!"
    with pytest.raises(MalformedMessageError, match="base64"):
        decrypt(wrapper)


def test_advertised_methods():
    assert not any("cbc" in uri for uri in supported_encryption_methods(allow_cbc=False))
    assert sum("cbc" in uri for uri in supported_encryption_methods(allow_cbc=True)) == 3


CIPHERTEXTS = {
    "gcm": encrypt(SECRET, KEY),
    "cbc": encrypt(SECRET, KEY, method=xmlsec.Transform.AES256),
}


@settings(max_examples=300, deadline=None)
@given(
    kind=st.sampled_from(["gcm", "cbc"]),
    value_index=st.integers(0, 1),
    replacement=st.binary(max_size=80),
    position=st.integers(0, 400),
)
def test_corrupt_ciphertext_never_escapes_as_another_exception(
    kind, value_index, replacement, position
):
    wrapper = copy.deepcopy(CIPHERTEXTS[kind])
    value = wrapper.findall(".//xenc:CipherValue", NS)[value_index]
    data = base64.b64decode(value.text)
    at = position % (len(data) + 1)
    changed = data[:at] + replacement + data[at + len(replacement) :]
    value.text = base64.b64encode(changed).decode()
    try:
        result = decrypt(wrapper, allow_cbc=True)
    except SAMLError:
        return
    # AES-CBC cannot detect every change, which is why it is opt-in.
    assert kind == "cbc" or (changed == data and result.text == "secret")


@pytest.mark.parametrize(
    "document", ['<p xmlns:x="urn:x"><x:a><x:b/></x:a></p>', '<p xmlns="urn:x"><a><b/></a></p>']
)
def test_namespaces_declared_outside(document):
    root = etree.fromstring(document)
    encrypt(root[0], KEY, in_place=True)
    assert [element.tag for element in decrypt(root[0]).iter()] == ["{urn:x}a", "{urn:x}b"]


@pytest.mark.parametrize(
    ("data", "accepted"),
    [
        (b'<?xml version="1.0"?><x:a xmlns:x="urn:x"/>', True),
        (b"<x:a/><x:a/>", False),
        (b"text", False),
        (b"</context><context>", False),
    ],
)
def test_encrypted_content_is_one_element(data, accepted):
    root = etree.fromstring('<p xmlns:x="urn:x"><x:a/></p>')
    encrypt(root[0], KEY, in_place=True)
    nonce, key = b"n" * 12, AESGCM.generate_key(256)
    transport = padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA1(), None)
    values = (
        KEY.certificate.public_key().encrypt(key, transport),
        nonce + AESGCM(key).encrypt(nonce, data, None),
    )
    for element, value in zip(root.iter(f"{{{XENC}}}CipherValue"), values, strict=True):
        element.text = base64.b64encode(value).decode()
    if accepted:
        assert decrypt(root[0]).tag == "{urn:x}a"
    else:
        with pytest.raises(DecryptionError, match="no configured key"):
            decrypt(root[0])
