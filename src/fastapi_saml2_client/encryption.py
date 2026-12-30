"""Decryption of XML Encryption elements, as used by EncryptedAssertion and its relatives."""

from collections.abc import Callable, Iterable
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from lxml import etree

from .constants import NS_DS, NS_XENC, NS_XENC11, NS_XSI
from .errors import DecryptionError, MalformedMessageError
from .keys import KeyPair
from .xml import (
    Element,
    children,
    decode_base64,
    optional_child,
    parse_xml,
    required_attribute,
    required_child,
    text_of,
)

_Digest = Callable[[], hashes.HashAlgorithm]

_GCM_KEY_BYTES: Final = {
    f"{NS_XENC11}aes256-gcm": 32,
    f"{NS_XENC11}aes192-gcm": 24,
    f"{NS_XENC11}aes128-gcm": 16,
}
_CBC_KEY_BYTES: Final = {
    f"{NS_XENC}aes256-cbc": 32,
    f"{NS_XENC}aes192-cbc": 24,
    f"{NS_XENC}aes128-cbc": 16,
}
_OAEP_MGF1P: Final = f"{NS_XENC}rsa-oaep-mgf1p"
_OAEP: Final = f"{NS_XENC11}rsa-oaep"

# SHA-1 is safe inside OAEP, which does not rely on collision resistance, and XML Encryption makes
# it the default. RSA PKCS#1 v1.5 key transport is broken and is never accepted.
_DIGESTS: Final[dict[str, _Digest]] = {
    f"{NS_DS}sha1": hashes.SHA1,
    f"{NS_XENC}sha256": hashes.SHA256,
    f"{NS_XENC}sha384": hashes.SHA384,
    "http://www.w3.org/2001/04/xmldsig-more#sha384": hashes.SHA384,
    f"{NS_XENC}sha512": hashes.SHA512,
}
_MGF_DIGESTS: Final[dict[str, _Digest]] = {
    f"{NS_XENC11}mgf1sha1": hashes.SHA1,
    f"{NS_XENC11}mgf1sha256": hashes.SHA256,
    f"{NS_XENC11}mgf1sha384": hashes.SHA384,
    f"{NS_XENC11}mgf1sha512": hashes.SHA512,
}

_GCM_NONCE_BYTES: Final = 12
_AES_BLOCK_BYTES: Final = 16
_MAX_ENCRYPTED_KEYS: Final = 4


def supported_encryption_methods(*, allow_cbc: bool) -> list[str]:
    """Return the algorithm URIs to advertise in metadata, in order of preference."""
    return [*_GCM_KEY_BYTES, *(_CBC_KEY_BYTES if allow_cbc else ()), _OAEP, _OAEP_MGF1P]


def decrypt_element(
    wrapper: Element, keys: Iterable[KeyPair], *, allow_cbc: bool, max_bytes: int
) -> Element:
    """Decrypt the single element inside an EncryptedAssertion, EncryptedID or EncryptedAttribute.

    The result is unauthenticated: anyone can encrypt to a public key. Its signature still has to
    be checked.
    """
    data = required_child(wrapper, "xenc", "EncryptedData")
    algorithm = required_attribute(required_child(data, "xenc", "EncryptionMethod"), "Algorithm")
    if algorithm in _CBC_KEY_BYTES and not allow_cbc:
        msg = (
            f"{algorithm} is unauthenticated encryption and is disabled; configure the identity "
            "provider to use AES-GCM, or set allow_cbc_encryption=True"
        )
        raise DecryptionError(msg)
    key_bytes = (_GCM_KEY_BYTES | _CBC_KEY_BYTES).get(algorithm)
    if key_bytes is None:
        msg = f"block encryption algorithm {algorithm!r} is not supported"
        raise DecryptionError(msg)

    ciphertext = _cipher_value(data)
    decrypt = _decrypt_gcm if algorithm in _GCM_KEY_BYTES else _decrypt_cbc
    private_keys = [
        pair.private_key for pair in keys if isinstance(pair.private_key, rsa.RSAPrivateKey)
    ]
    for encrypted_key in _encrypted_keys(wrapper, data):
        oaep = _oaep_padding(encrypted_key)
        wrapped = _cipher_value(encrypted_key)
        for private_key in private_keys:
            try:
                content_key = private_key.decrypt(wrapped, oaep)
                if len(content_key) == key_bytes:
                    return _parse_inside(wrapper, decrypt(content_key, ciphertext), max_bytes)
            except (ValueError, InvalidTag, MalformedMessageError):
                continue
    # One message for every failure, so that nothing downstream can act as a decryption oracle.
    msg = "no configured key could decrypt the element"
    raise DecryptionError(msg)


def _parse_inside(wrapper: Element, data: bytes, max_bytes: int) -> Element:
    """Parse decrypted XML with the namespaces declared around it (XML Encryption 4.5)."""
    # Canonicalization drops xsi from the wrapper if only the encrypted part uses it.
    context = etree.Element("context", nsmap={"xsi": NS_XSI} | wrapper.nsmap)
    start, end = etree.tostring(context).removesuffix(b"/>") + b">", b"</context>"
    try:
        root = parse_xml(start + data + end, max_bytes=len(start) + max_bytes + len(end))
    except MalformedMessageError:
        # An XML declaration, for example, is only allowed at the start of a document.
        return parse_xml(data, max_bytes=max_bytes)
    if len(root) != 1:
        msg = f"expected one encrypted element but found {len(root)}"
        raise MalformedMessageError(msg)
    return root[0]


def _encrypted_keys(wrapper: Element, data: Element) -> list[Element]:
    """Find the wrapped keys, which SAML allows inside or next to EncryptedData (Core 2.2.4)."""
    key_info = optional_child(data, "ds", "KeyInfo")
    inside = [] if key_info is None else children(key_info, "xenc", "EncryptedKey")
    found = [*inside, *children(wrapper, "xenc", "EncryptedKey")]
    if len(found) > _MAX_ENCRYPTED_KEYS:
        # Each one costs an RSA operation, and nothing has been authenticated yet.
        msg = f"the element has more than {_MAX_ENCRYPTED_KEYS} encrypted keys"
        raise DecryptionError(msg)
    return found


def _oaep_padding(encrypted_key: Element) -> padding.OAEP:
    method = required_child(encrypted_key, "xenc", "EncryptionMethod")
    algorithm = required_attribute(method, "Algorithm")
    if algorithm not in {_OAEP, _OAEP_MGF1P}:
        msg = f"key transport algorithm {algorithm!r} is not supported"
        raise DecryptionError(msg)
    digest = _digest(_DIGESTS, optional_child(method, "ds", "DigestMethod"), f"{NS_DS}sha1")
    # rsa-oaep-mgf1p fixes the mask function to SHA-1, so an MGF element only counts for rsa-oaep.
    mgf = optional_child(method, "xenc11", "MGF") if algorithm == _OAEP else None
    mgf_digest = _digest(_MGF_DIGESTS, mgf, f"{NS_XENC11}mgf1sha1")
    params = optional_child(method, "xenc", "OAEPparams")
    label = None if params is None else decode_base64(text_of(params), "OAEPparams")
    return padding.OAEP(mgf=padding.MGF1(mgf_digest), algorithm=digest, label=label)


def _digest(
    table: dict[str, _Digest], method: Element | None, default: str
) -> hashes.HashAlgorithm:
    uri = default if method is None else required_attribute(method, "Algorithm")
    if uri not in table:
        msg = f"digest algorithm {uri!r} is not supported for key transport"
        raise DecryptionError(msg)
    return table[uri]()


def _decrypt_gcm(key: bytes, data: bytes) -> bytes:
    return AESGCM(key).decrypt(data[:_GCM_NONCE_BYTES], data[_GCM_NONCE_BYTES:], None)


def _decrypt_cbc(key: bytes, data: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(data[:_AES_BLOCK_BYTES])).decryptor()
    padded = decryptor.update(data[_AES_BLOCK_BYTES:]) + decryptor.finalize()
    # XML Encryption 5.2 gives meaning only to the last padding byte, so this is not PKCS#7.
    if not padded or not 1 <= padded[-1] <= _AES_BLOCK_BYTES:
        msg = "invalid padding"
        raise ValueError(msg)
    return padded[: -padded[-1]]


def _cipher_value(element: Element) -> bytes:
    cipher_data = required_child(element, "xenc", "CipherData")
    return decode_base64(text_of(required_child(cipher_data, "xenc", "CipherValue")), "CipherValue")
