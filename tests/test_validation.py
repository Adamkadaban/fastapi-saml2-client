"""Every rule of the Web Browser SSO profile, each tested by breaking only that rule."""

from dataclasses import replace
from datetime import timedelta

import pytest
from conftest import NOW, REQUEST_ID
from idp import NS, SP_ENTITY_ID, XMLNS, AssertionSpec, encrypt, sign
from lxml import etree

from fastapi_saml2_client.bindings import InboundMessage
from fastapi_saml2_client.constants import AUTHN_CONTEXT_REFEDS_MFA
from fastapi_saml2_client.errors import (
    AuthnFailedError,
    DecryptionError,
    MalformedMessageError,
    SignatureError,
    ValidationError,
)
from fastapi_saml2_client.validation import validate_response

MINUTE = timedelta(minutes=1)


@pytest.fixture
def validate(idp_metadata, policy, expected):
    def run(response, *, now=NOW, expected=expected, **changes):
        message = InboundMessage("SAMLResponse", etree.tostring(response))
        return validate_response(
            message,
            idp=idp_metadata,
            policy=replace(policy, **changes),
            expected=expected,
            now=now,
        )

    return run


def test_accepts_a_correct_response(idp, spec, validate):
    result = validate(idp.response(spec))
    user = result.user
    assert user.name_id.value == "albert@example.edu"
    assert user.name_id.format.endswith("emailAddress")
    assert user.get("mail") == user.email == "albert@example.edu"
    assert user.get_all("eduPersonAffiliation") == ("member", "student")
    assert user.session_index == "session-1"
    assert user.issued_at == NOW
    assert user.idp_entity_id == idp.entity_id
    assert result.assertion_id == "_assertion"


@pytest.mark.parametrize(
    ("name", "attribute"),
    [
        ("uid", "urn:oid:0.9.2342.19200300.100.1.1"),
        ("mail", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"),
        ("mail", "email"),
        ("sn", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname"),
        ("givenName", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname"),
        ("displayName", "http://schemas.microsoft.com/identity/claims/displayname"),
        ("eduPersonPrincipalName", "urn:oid:1.3.6.1.4.1.5923.1.1.1.6"),
        ("eduPersonEntitlement", "urn:oid:1.3.6.1.4.1.5923.1.1.1.7"),
        ("eduPersonScopedAffiliation", "urn:oid:1.3.6.1.4.1.5923.1.1.1.9"),
        ("subject-id", "urn:oasis:names:tc:SAML:attribute:subject-id"),
        ("pairwise-id", "urn:oasis:names:tc:SAML:attribute:pairwise-id"),
    ],
)
def test_names_of_common_attributes(idp, spec, validate, name, attribute):
    user = validate(idp.response(replace(spec, attributes={attribute: ["x"]}))).user
    assert user.get(name) == "x"
    exact = {attribute: ["x"], name: ["exact"]}
    assert validate(idp.response(replace(spec, attributes=exact))).user.get(name) == "exact"


@pytest.mark.parametrize("signed", ["assertion", "response", "both"])
@pytest.mark.parametrize("encrypted", [False, True])
def test_accepts_any_signature_that_covers_the_assertion(
    idp, spec, validate, sp_key, signed, encrypted
):
    response = idp.response(spec, signed=signed, encrypt_for=sp_key if encrypted else None)
    result = validate(response, require_signed_assertions=signed != "response")
    assert result.user.name_id.value == "albert@example.edu"


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        pytest.param({"version": "1.1"}, "unsupported SAML version", id="version"),
        pytest.param({"issuer": "https://evil.example"}, "issued by", id="issuer"),
        pytest.param({"issuer_attributes": ' Format="urn:x"'}, "issued by", id="issuer-format"),
        pytest.param({"issue_instant": NOW + 2 * MINUTE}, "in the future", id="issued-in-future"),
        pytest.param({"issue_instant": NOW - 11 * MINUTE}, "too old", id="issued-long-ago"),
        pytest.param({"in_response_to": "_other"}, "answers request", id="in-response-to"),
        pytest.param({"in_response_to": None}, "answers request", id="no-in-response-to"),
        pytest.param({"recipient": "https://evil.example/acs"}, "recipient", id="recipient"),
        pytest.param({"recipient": None}, "recipient", id="no-recipient"),
        pytest.param({"method": "urn:x"}, "not supported", id="confirmation-method"),
        pytest.param({"confirmations": ""}, "none present", id="no-confirmation"),
        pytest.param(
            {"confirmation_extra": ' NotBefore="2026-03-01T12:01:01Z"'},
            "confirmation is not valid before",
            id="confirmation-not-before",
        ),
        pytest.param(
            {"confirmation_expires": NOW - MINUTE}, "confirmation expired", id="confirmation-expiry"
        ),
        pytest.param({"not_before": NOW + 2 * MINUTE}, "not valid before", id="not-before"),
        pytest.param({"not_on_or_after": NOW - MINUTE}, "assertion expired", id="not-on-or-after"),
        pytest.param({"audiences": ()}, "not restricted", id="no-audience"),
        pytest.param({"audiences": (("https://x",),)}, "intended for", id="audience"),
        pytest.param(
            {"audiences": ((SP_ENTITY_ID,), ("https://x",))}, "intended for", id="all-audiences"
        ),
        pytest.param(
            {"conditions_extra": '<x:Custom xmlns:x="urn:x"/>'},
            "unknown conditions: Custom",
            id="unknown-condition",
        ),
        pytest.param({"authn_statement": ""}, "one AuthnStatement", id="no-authn-statement"),
        pytest.param(
            {"session_not_on_or_after": NOW - MINUTE}, "session ended", id="session-expiry"
        ),
    ],
)
def test_rejects_a_signed_assertion_that_breaks_one_rule(idp, spec, validate, changes, error):
    response = idp.response(replace(spec, **changes), in_response_to=REQUEST_ID)
    with pytest.raises(ValidationError, match=error):
        validate(response)


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"version": "1.1"}, "unsupported SAML version"),
        ({"issuer": "https://evil.example"}, "issued by"),
        ({"destination": "https://other.example/acs"}, "addressed to"),
        ({"in_response_to": "_other"}, "answers request"),
        ({"in_response_to": None}, "answers request"),
    ],
)
def test_rejects_a_response_envelope_that_breaks_one_rule(idp, spec, validate, changes, error):
    with pytest.raises(ValidationError, match=error):
        validate(idp.response(spec, **changes))


@pytest.mark.parametrize("change", [lambda url: url + "x", lambda url: url[:-1]])
def test_addresses_have_to_match_exactly(idp, spec, validate, change):
    for wrong in (
        {"spec": replace(spec, recipient=change(spec.recipient))},
        {"spec": replace(spec, audiences=((change(SP_ENTITY_ID),),))},
        {"spec": spec, "destination": change(spec.recipient)},
    ):
        with pytest.raises(ValidationError):
            validate(idp.response(**wrong))


def test_destination_is_mandatory_only_on_signed_responses(idp, spec, validate):
    validate(idp.response(spec, destination=None))
    with pytest.raises(ValidationError, match="addressed to None"):
        validate(idp.response(spec, destination=None, signed="both"))


@pytest.mark.parametrize(
    ("changes", "offset", "accepted"),
    [
        ({"not_on_or_after": NOW}, 59.999, True),
        ({"not_on_or_after": NOW}, 60, False),
        ({"confirmation_expires": NOW}, 59.999, True),
        ({"confirmation_expires": NOW}, 60, False),
        ({"session_not_on_or_after": NOW}, 59.999, True),
        ({"session_not_on_or_after": NOW}, 60, False),
        ({"not_before": NOW}, -60, True),
        ({"not_before": NOW}, -60.001, False),
        ({"issue_instant": NOW}, -60, True),
        ({"issue_instant": NOW}, -60.001, False),
        ({"issue_instant": NOW}, 659.999, True),
        ({"issue_instant": NOW}, 660, False),
    ],
)
def test_time_limits_are_exact(idp, spec, validate, changes, offset, accepted):
    now = NOW + timedelta(seconds=offset)
    # The other timestamps get out of the way so that only the one under test can fail.
    wide = {
        "issue_instant": now,
        "not_before": NOW - timedelta(days=1),
        "not_on_or_after": NOW + timedelta(days=1),
        "confirmation_expires": NOW + timedelta(days=1),
    }
    response = idp.response(replace(spec, **(wide | changes)))
    if accepted:
        validate(response, now=now)
    else:
        with pytest.raises(ValidationError):
            validate(response, now=now)


def test_no_confirmation_outlives_the_replay_record(idp, spec, validate):
    """With several confirmations, the first one to expire must not decide."""
    soon, late = (
        etree.tostring(
            etree.fromstring(replace(spec, confirmation_expires=expires).xml()).find(
                ".//saml:SubjectConfirmation", NS
            )
        ).decode()
        for expires in (NOW + MINUTE, NOW + timedelta(days=1))
    )
    response = idp.response(
        replace(spec, confirmations=soon + late, not_on_or_after=NOW + timedelta(days=1))
    )
    deadline = validate(response).replay_until
    validate(response, now=deadline - timedelta(microseconds=1))
    with pytest.raises(ValidationError, match="too old"):
        validate(response, now=deadline)


def test_one_good_confirmation_among_several_is_enough(idp, spec, validate):
    good = etree.fromstring(spec.xml()).find(".//saml:SubjectConfirmation", NS)
    xml = etree.tostring(good).decode()
    others = (
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"/>'
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>'
    )
    validate(idp.response(replace(spec, confirmations=others + xml)))
    with pytest.raises(ValidationError, match=r"holder-of-key.*SubjectConfirmationData"):
        validate(idp.response(replace(spec, confirmations=others)))


class TestSignaturePolicy:
    def test_unsigned_response_is_rejected(self, idp, spec, validate):
        with pytest.raises(SignatureError, match="assertion is not signed"):
            validate(idp.response(spec, signed="none"))

    def test_unsigned_response_is_rejected_even_with_lax_settings(self, idp, spec, validate):
        with pytest.raises(SignatureError, match="assertion is not signed"):
            validate(idp.response(spec, signed="none"), require_signed_assertions=False)

    def test_response_signature_alone_is_not_enough_by_default(self, idp, spec, validate):
        with pytest.raises(SignatureError, match="assertion is not signed"):
            validate(idp.response(spec, signed="response"))

    def test_response_signature_can_be_required(self, idp, spec, validate):
        with pytest.raises(SignatureError, match="response is not signed"):
            validate(idp.response(spec), require_signed_responses=True)
        validate(idp.response(spec, signed="both"), require_signed_responses=True)

    @pytest.mark.parametrize("signed", ["assertion", "response", "both"])
    def test_untrusted_key_is_rejected(self, idp, spec, validate, other_key, signed):
        with pytest.raises(SignatureError, match="could not be verified"):
            validate(
                idp.response(spec, signed=signed, key=other_key), require_signed_assertions=False
            )

    def test_a_bad_assertion_signature_is_not_excused_by_a_good_response_signature(
        self, idp, spec, validate, other_key
    ):
        response = idp.response(spec, signed="none")
        sign(response.find("saml:Assertion", NS), other_key)
        sign(response, idp.key)
        with pytest.raises(SignatureError, match="Assertion signature could not be verified"):
            validate(response, require_signed_assertions=False)


class TestResponseIssuer:
    """Profiles 4.1.4.2 requires it if the response is signed or the assertion encrypted."""

    def without_issuer(self, idp, spec, **options):
        response = idp.response(spec, signed=options.pop("signed", "assertion"), **options)
        response.remove(response.find("saml:Issuer", NS))
        return response

    def test_optional_otherwise(self, idp, spec, validate):
        validate(self.without_issuer(idp, spec))

    def test_mandatory(self, idp, spec, validate, sp_key):
        with pytest.raises(MalformedMessageError, match="does not contain Issuer"):
            validate(self.without_issuer(idp, spec, encrypt_for=sp_key))
        signed = sign(self.without_issuer(idp, spec), idp.key)
        with pytest.raises(MalformedMessageError, match="does not contain Issuer"):
            validate(signed)


class TestStatus:
    def test_failure_is_reported_with_all_codes(self, idp, spec, validate):
        prefix = "urn:oasis:names:tc:SAML:2.0:status:"
        status = (
            f'<samlp:StatusCode Value="{prefix}Responder">'
            f'<samlp:StatusCode Value="{prefix}NoPassive"/></samlp:StatusCode>'
            "<samlp:StatusMessage>nobody is signed in</samlp:StatusMessage>"
        )
        with pytest.raises(AuthnFailedError, match="nobody is signed in") as caught:
            validate(idp.response(spec, status=status, body="", signed="none"))
        assert caught.value.status == (f"{prefix}Responder", f"{prefix}NoPassive")
        assert caught.value.status_message == "nobody is signed in"

    def test_assertion_does_not_outweigh_a_failure_status(self, idp, spec, validate):
        with pytest.raises(AuthnFailedError):
            validate(idp.response(spec, status='<samlp:StatusCode Value="urn:x"/>'))

    def test_status_code_is_mandatory(self, idp, spec, validate):
        with pytest.raises(MalformedMessageError, match="StatusCode"):
            validate(idp.response(spec, status="<samlp:StatusMessage/>"))


class TestAssertionCount:
    def test_none(self, idp, spec, validate):
        with pytest.raises(ValidationError, match="received 0"):
            validate(idp.response(spec, body=""))

    def test_two(self, idp, spec, validate):
        response = idp.response(spec)
        response.append(sign(etree.fromstring(replace(spec, assertion_id="_b").xml()), idp.key))
        with pytest.raises(ValidationError, match="received 2"):
            validate(response)

    def test_plain_next_to_encrypted(self, idp, spec, validate, sp_key):
        response = idp.response(spec)
        extra = etree.fromstring(replace(spec, assertion_id="_b").xml())
        response.append(encrypt(sign(extra, idp.key), sp_key))
        with pytest.raises(ValidationError, match="received 2"):
            validate(response)


class TestUnsolicited:
    def test_accepted_without_in_response_to(self, idp, spec, validate):
        response = idp.response(replace(spec, in_response_to=None))
        assert validate(response, expected=None).user.name_id.value == "albert@example.edu"

    def test_must_not_answer_a_request_anywhere(self, idp, spec, validate):
        with pytest.raises(ValidationError, match="answers request"):
            validate(idp.response(spec), expected=None)
        with pytest.raises(ValidationError, match="answers request"):
            validate(idp.response(spec, in_response_to=None), expected=None)


class TestAuthentication:
    def test_force_authn_needs_a_recent_authentication(self, idp, spec, validate, expected):
        strict = replace(expected, force_authn=True)
        old = replace(spec, authn_instant=NOW - 2 * MINUTE)
        validate(idp.response(old))
        with pytest.raises(ValidationError, match="did not reauthenticate"):
            validate(idp.response(old), expected=strict)
        validate(idp.response(replace(spec, authn_instant=NOW - MINUTE)), expected=strict)

    def test_requested_context_must_be_met(self, idp, spec, validate, expected):
        strict = replace(expected, authn_contexts=(AUTHN_CONTEXT_REFEDS_MFA,))
        with pytest.raises(ValidationError, match="not one of those requested"):
            validate(idp.response(spec), expected=strict)
        mfa = replace(spec, authn_context=AUTHN_CONTEXT_REFEDS_MFA)
        result = validate(idp.response(mfa), expected=strict)
        assert result.user.authn_context == AUTHN_CONTEXT_REFEDS_MFA

    def test_missing_context_class_does_not_meet_a_request(self, idp, spec, validate, expected):
        statement = (
            '<saml:AuthnStatement AuthnInstant="2026-03-01T12:00:00Z"><saml:AuthnContext>'
            "<saml:AuthnContextDeclRef>urn:x</saml:AuthnContextDeclRef></saml:AuthnContext>"
            "</saml:AuthnStatement>"
        )
        response = idp.response(replace(spec, authn_statement=statement))
        assert validate(response).user.authn_context is None
        with pytest.raises(ValidationError, match="context None"):
            validate(response, expected=replace(expected, authn_contexts=("urn:x",)))


class TestIdentity:
    def test_name_id_is_optional(self, idp, spec, validate):
        user = validate(idp.response(replace(spec, name_id=None))).user
        assert user.name_id is None
        assert user.email == "albert@example.edu"

    def test_email_falls_back_to_the_name_id(self, idp, spec, validate):
        assert validate(idp.response(replace(spec, attributes={}))).user.email == (
            "albert@example.edu"
        )
        opaque = replace(spec, attributes={}, name_id_attributes="")
        assert validate(idp.response(opaque)).user.email is None

    @pytest.mark.parametrize(
        "name",
        ["urn:oid:1.2.840.113549.1.9.1", "email", "urn:oid:0.9.2342.19200300.100.1.3"],
    )
    def test_email_under_the_names_that_providers_use(self, idp, spec, validate, name):
        user = validate(idp.response(replace(spec, attributes={name: ["a@b.c"]}))).user
        assert user.email == user.get("mail") == "a@b.c"

    @pytest.mark.parametrize("name", ["admin ", "\nadmin", "adm in"])
    def test_names_are_exactly_what_was_signed(self, idp, spec, validate, name):
        """Someone who may call themselves "admin " must not become "admin"."""
        user = validate(idp.response(replace(spec, name_id=name, attributes={"a": [name]}))).user
        assert (user.name_id.value, user.get("a")) == (name, name)

    def test_qualifiers_are_kept(self, idp, spec, validate):
        attributes = 'NameQualifier="a" SPNameQualifier="b"'
        name_id = validate(idp.response(replace(spec, name_id_attributes=attributes))).user.name_id
        assert (name_id.name_qualifier, name_id.sp_name_qualifier) == ("a", "b")

    def test_encrypted_name_id(self, idp, spec, validate, sp_key):
        element = etree.fromstring(f'<saml:NameID xmlns:saml="{NS["saml"]}">hidden</saml:NameID>')
        wrapper = etree.tostring(encrypt(element, sp_key, wrapper="EncryptedID")).decode()
        both = replace(spec, subject_extra=wrapper)
        with pytest.raises(MalformedMessageError, match="more than one identifier"):
            validate(idp.response(both))
        user = validate(idp.response(replace(both, name_id=None))).user
        assert user.name_id.value == "hidden"

    def test_encrypted_element_of_the_wrong_type(self, idp, spec, validate, sp_key):
        element = etree.fromstring(f'<saml:Issuer xmlns:saml="{NS["saml"]}">x</saml:Issuer>')
        wrapper = etree.tostring(encrypt(element, sp_key, wrapper="EncryptedID")).decode()
        with pytest.raises(MalformedMessageError, match="expected an encrypted NameID"):
            validate(idp.response(replace(spec, name_id=None, subject_extra=wrapper)))


class TestAttributes:
    def statement(self, spec: AssertionSpec, inner: str) -> AssertionSpec:
        return replace(
            spec, attribute_statement=f"<saml:AttributeStatement>{inner}</saml:AttributeStatement>"
        )

    def test_value_kinds(self, idp, spec, validate):
        inner = (
            '<saml:Attribute xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" Name="a">'
            "<saml:AttributeValue>one</saml:AttributeValue>"
            "<saml:AttributeValue/>"
            '<saml:AttributeValue xsi:nil="true"/>'
            "<saml:AttributeValue><saml:NameID>targeted </saml:NameID></saml:AttributeValue>"
            "<saml:AttributeValue><saml:NameID>x<saml:y/></saml:NameID></saml:AttributeValue>"
            '<saml:AttributeValue><x:y xmlns:x="urn:x">structured</x:y></saml:AttributeValue>'
            "</saml:Attribute>"
            '<saml:Attribute Name="a"><saml:AttributeValue>two</saml:AttributeValue>'
            '</saml:Attribute><saml:Attribute Name="empty"/>'
        )
        user = validate(idp.response(self.statement(spec, inner))).user
        assert user.attributes == {"a": ("one", "", "targeted ", "two"), "empty": ()}
        assert user.get("empty", "default") == "default"

    def test_friendly_name_is_not_trusted(self, idp, spec, validate):
        inner = (
            '<saml:Attribute Name="urn:x" FriendlyName="mail">'
            "<saml:AttributeValue>admin@example.edu</saml:AttributeValue></saml:Attribute>"
        )
        assert validate(idp.response(self.statement(spec, inner))).user.get("mail") is None

    def test_encrypted_attribute(self, idp, spec, validate, sp_key):
        element = etree.fromstring(
            f'<saml:Attribute xmlns:saml="{NS["saml"]}" Name="secret">'
            "<saml:AttributeValue>value</saml:AttributeValue></saml:Attribute>"
        )
        inner = etree.tostring(encrypt(element, sp_key, wrapper="EncryptedAttribute")).decode()
        user = validate(idp.response(self.statement(spec, inner))).user
        assert user.get("secret") == "value"

    def test_unexpected_element(self, idp, spec, validate):
        with pytest.raises(MalformedMessageError, match="unexpected Issuer"):
            validate(idp.response(self.statement(spec, "<saml:Issuer>x</saml:Issuer>")))


class TestEncryptionPolicy:
    def test_encryption_can_be_required(self, idp, spec, validate, sp_key):
        validate(idp.response(spec, encrypt_for=sp_key), require_encrypted_assertions=True)
        with pytest.raises(ValidationError, match="not encrypted"):
            validate(idp.response(spec), require_encrypted_assertions=True)

    def test_encryption_does_not_replace_a_signature(self, idp, spec, validate, sp_key):
        """Anyone can encrypt to a public key, so this is what a forgery would look like."""
        with pytest.raises(SignatureError, match="not signed"):
            validate(idp.response(spec, signed="none", encrypt_for=sp_key))

    def test_wrong_recipient(self, idp, spec, validate, other_key):
        with pytest.raises(DecryptionError, match="no configured key"):
            validate(idp.response(spec, encrypt_for=other_key))


def test_other_messages_are_not_responses(idp, validate):
    request = etree.fromstring(idp.logout_request(now=NOW))
    with pytest.raises(MalformedMessageError, match="expected a Response"):
        validate(request)


def test_confirmation_that_is_already_valid(idp, spec, validate):
    """Profiles 4.1.4.2 forbids NotBefore, but some providers send it."""
    extra = ' NotBefore="2026-03-01T12:01:00Z"'
    validate(idp.response(replace(spec, confirmation_extra=extra)))


def test_request_id_has_to_be_signed(idp, spec, validate):
    """CVE-2026-49284: outside the assertion, anyone can add the ID that we are waiting for."""
    response = idp.response(replace(spec, in_response_to=None), in_response_to=REQUEST_ID)
    with pytest.raises(ValidationError, match="answers request None"):
        validate(response)


XSI = 'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'


def reparse(element):
    return etree.fromstring(etree.tostring(element))


@pytest.fixture
def inheriting(idp, spec):
    """A response whose assertion uses prefixes that only the response declares."""
    text = etree.tostring(idp.response(spec, signed="none")).decode()
    head, tag, tail = text.partition("<saml:Assertion")
    tail = tail.replace(f" {XMLNS}", "").replace(
        "<saml:AttributeValue>", '<saml:AttributeValue xsi:nil="0">'
    )
    head = head.replace(XMLNS, f'{XMLNS} {XSI} xmlns:xs="http://www.w3.org/2001/XMLSchema"')
    return etree.fromstring(head + tag + tail)


@pytest.mark.parametrize("encrypted", [False, True])
@pytest.mark.parametrize("response_signed", [False, True])
def test_assertion_may_use_namespaces_of_the_response(
    idp, sp_key, validate, inheriting, encrypted, response_signed
):
    sign(inheriting.find("saml:Assertion", NS), idp.key, prefixes=["xs"])
    response = reparse(inheriting)
    if encrypted:
        encrypt(response.find("saml:Assertion", NS), sp_key, in_place=True)
    if response_signed:
        response = sign(reparse(response), idp.key)
    assert validate(response).user.email == "albert@example.edu"


def test_encrypted_parts_may_use_namespaces_of_the_response(idp, sp_key, validate, inheriting):
    for path, wrapper in (("NameID", "EncryptedID"), ("Attribute", "EncryptedAttribute")):
        encrypt(inheriting.find(f".//saml:{path}", NS), sp_key, wrapper=wrapper, in_place=True)
    response = reparse(inheriting)
    sign(response.find("saml:Assertion", NS), idp.key)
    user = validate(reparse(response)).user
    assert (user.name_id.value, user.email) == ("albert@example.edu", "albert@example.edu")


def test_unsigned_assertion_in_a_signed_response_comes_from_the_signed_copy(
    idp, sp_key, validate, inheriting
):
    encrypt(inheriting.find("saml:Assertion", NS), sp_key, in_place=True)
    login = validate(sign(reparse(inheriting), idp.key), require_signed_assertions=False)
    assert login.user.email == "albert@example.edu"
