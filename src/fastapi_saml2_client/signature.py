"""Enveloped XML signatures, restricted to the SAML profile of XML Signature (Core 5.4)."""

from collections.abc import Iterable
from typing import Final

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from lxml import etree
from signxml import (
    CanonicalizationMethod,
    DigestAlgorithm,
    SignatureConfiguration,
    SignatureMethod,
    XMLSigner,
    XMLVerifier,
)
from signxml.exceptions import SignXMLException

from .constants import (
    C14N_EXCLUSIVE,
    C14N_EXCLUSIVE_WITH_COMMENTS,
    NS_DS,
    TRANSFORM_ENVELOPED,
)
from .errors import ConfigurationError, SignatureError, UntrustedSignatureError
from .keys import SIGNATURE_ALGORITHMS, KeyPair, check_public_key
from .xml import (
    Element,
    children,
    local_name,
    optional_child,
    required_attribute,
    required_child,
    serialize,
)

_ALLOWED_C14N: Final = frozenset({C14N_EXCLUSIVE, C14N_EXCLUSIVE_WITH_COMMENTS})
_ALLOWED_TRANSFORMS: Final = _ALLOWED_C14N | {TRANSFORM_ENVELOPED}
_DIGESTS: Final = frozenset(
    {DigestAlgorithm.SHA256, DigestAlgorithm.SHA384, DigestAlgorithm.SHA512}
)
_METHODS: Final = frozenset(SignatureMethod(uri) for uri in SIGNATURE_ALGORITHMS)


def is_signed(element: Element) -> bool:
    """Whether the element carries its own signature, valid or not."""
    return bool(children(element, "ds", "Signature"))


def sign_element(element: Element, key: KeyPair, algorithm: str) -> Element:
    """Return a signed copy of a SAML message, placing the signature where the schema expects it."""
    placeholder = etree.Element(f"{{{NS_DS}}}Signature", {"Id": "placeholder"}, {"ds": NS_DS})
    issuer = optional_child(element, "saml", "Issuer")
    element.insert(0 if issuer is None else element.index(issuer) + 1, placeholder)
    try:
        return XMLSigner(
            signature_algorithm=SignatureMethod(algorithm),
            digest_algorithm=DigestAlgorithm.SHA256,
            c14n_algorithm=CanonicalizationMethod(C14N_EXCLUSIVE),
        ).sign(
            element,
            key=key.private_key,
            cert=[key.certificate],
            reference_uri=f"#{required_attribute(element, 'ID')}",
            id_attribute="ID",
        )
    except SignXMLException as exc:
        msg = f"could not sign the message: {exc}"
        raise ConfigurationError(msg) from exc


def verify_element(element: Element, certificates: Iterable[x509.Certificate]) -> Element:
    """Verify an element's own signature and return a copy built only from the signed bytes.

    Callers must read data from the returned element and never from the one passed in. That rule is
    what defeats signature wrapping: whatever else an attacker put into the document is not in the
    result.
    """
    signature = optional_child(element, "ds", "Signature")
    if signature is None:
        msg = f"{local_name(element)} is not signed"
        raise SignatureError(msg)
    element_id = required_attribute(element, "ID")
    _check_structure(signature, element_id)

    # Serializing detaches the element from its document, so nothing outside it can be referenced.
    document = serialize(element)
    failures = []
    for certificate in certificates:
        try:
            check_public_key(certificate.public_key())
            signed = _verify_with(document, certificate)
        except (
            SignXMLException,
            InvalidSignature,
            UnsupportedAlgorithm,
            ConfigurationError,
            etree.LxmlError,
            TypeError,
            ValueError,
        ) as exc:
            failures.append(f"{type(exc).__name__}: {exc}")
            continue
        if signed is None or signed.tag != element.tag or signed.get("ID") != element_id:
            msg = f"the signature does not cover the {local_name(element)}"
            raise SignatureError(msg)
        return signed
    reasons = "; ".join(failures) or "no trusted certificates are available"
    msg = f"{local_name(element)} signature could not be verified ({reasons})"
    raise UntrustedSignatureError(msg)


def _verify_with(document: bytes, certificate: x509.Certificate) -> Element | None:
    config = SignatureConfiguration(
        location="./",
        expect_references=1,
        signature_methods=_METHODS,
        digest_algorithms=_DIGESTS,
        # The key is pinned by metadata, so whatever key the message itself carries is irrelevant.
        ignore_ambiguous_key_info=True,
        # Certificates in SAML metadata only carry keys, and their expiry must be ignored
        # (Metadata Interoperability Profile 2.6.1).
        verification_time=certificate.not_valid_before_utc,
        # SAML defines none, so an ML-DSA signature with one was made for something else.
        signature_context=b"",
    )
    result = XMLVerifier().verify(
        document, x509_cert=certificate, id_attribute="ID", expect_config=config
    )
    return None if isinstance(result, list) else result.signed_xml


def _check_structure(signature: Element, element_id: str) -> None:
    """Apply the restrictions SAML places on signatures (Core 5.4.2 to 5.4.4)."""
    signed_info = required_child(signature, "ds", "SignedInfo")
    c14n = required_child(signed_info, "ds", "CanonicalizationMethod").get("Algorithm")
    if c14n not in _ALLOWED_C14N:
        msg = f"canonicalization algorithm {c14n!r} is not allowed"
        raise SignatureError(msg)
    if children(signature, "ds", "Object"):
        msg = "signatures must not contain ds:Object"
        raise SignatureError(msg)
    reference = required_child(signed_info, "ds", "Reference")
    if reference.get("URI") != f"#{element_id}":
        msg = "the signature must reference the element that contains it"
        raise SignatureError(msg)
    transforms = optional_child(reference, "ds", "Transforms")
    algorithms = {
        transform.get("Algorithm")
        for transform in ([] if transforms is None else children(transforms, "ds", "Transform"))
    }
    if TRANSFORM_ENVELOPED not in algorithms or not algorithms <= _ALLOWED_TRANSFORMS:
        msg = f"signature transforms {sorted(map(str, algorithms))} are not allowed"
        raise SignatureError(msg)
    if not algorithms & _ALLOWED_C14N:
        msg = "the signature must use exclusive canonicalization"
        raise SignatureError(msg)
