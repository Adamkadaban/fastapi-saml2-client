"""Validation of messages received from the identity provider.

Nothing here keeps state or performs I/O. Replay detection and matching a response to a login that
is in progress need shared storage, so the caller does both with the values returned here.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from .bindings import InboundMessage
from .constants import (
    CM_BEARER,
    NAMEID_ENTITY,
    NS_SAML,
    NS_XSI,
    STATUS_SUCCESS,
)
from .encryption import decrypt_element
from .errors import (
    AuthnFailedError,
    MalformedMessageError,
    SignatureError,
    ValidationError,
)
from .keys import KeyPair
from .metadata import IdPMetadata
from .models import NameID, SAMLUser
from .signature import is_signed, verify_element
from .xml import (
    Element,
    children,
    datetime_attribute,
    local_name,
    optional_child,
    parse_datetime,
    parse_xml,
    qname,
    required_attribute,
    required_child,
    required_text,
    serialize,
    text_of,
)

_KNOWN_CONDITIONS = frozenset(
    qname("saml", name) for name in ("AudienceRestriction", "OneTimeUse", "ProxyRestriction")
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReceiverPolicy:
    """What this service provider accepts."""

    entity_id: str
    acs_url: str
    slo_url: str
    slo_soap_url: str = ""
    keys: Sequence[KeyPair] = ()
    require_signed_assertions: bool = True
    require_signed_responses: bool = False
    require_encrypted_assertions: bool = False
    allow_cbc_encryption: bool = False
    authn_contexts: Sequence[str] = ()
    """Acceptable authentication contexts for logins that the identity provider started."""
    clock_skew: timedelta = timedelta(seconds=60)
    max_message_age: timedelta = timedelta(minutes=10)
    max_bytes: int = 256 * 1024


@dataclass(frozen=True, slots=True, kw_only=True)
class ExpectedLogin:
    """The login attempt a response has to answer."""

    request_id: str
    issued_at: datetime
    authn_contexts: Sequence[str] = ()
    force_authn: bool = False


@dataclass(frozen=True, slots=True)
class ValidatedLogin:
    """The outcome of a successful validation."""

    user: SAMLUser
    assertion_id: str
    replay_until: datetime
    """The assertion ID must be remembered until this time."""


@dataclass(frozen=True, slots=True)
class LogoutRequest:
    """A validated request to end a user's sessions."""

    request_id: str
    issued_at: datetime
    name_id: NameID
    session_indexes: tuple[str, ...]
    """The sessions to end. Empty means all of the user's sessions."""


@dataclass(frozen=True, slots=True)
class LogoutResponse:
    """A validated answer to one of our logout requests."""

    in_response_to: str
    status: tuple[str, ...]

    @property
    def succeeded(self) -> bool:
        """Whether the provider ended the session everywhere."""
        return self.status == (STATUS_SUCCESS,)

    @property
    def provider_session_ended(self) -> bool:
        """Whether the provider ended its own session, if not everywhere (Core 3.7.3.2)."""
        return self.status[0] == STATUS_SUCCESS


def peek_in_response_to(message: InboundMessage, *, max_bytes: int) -> str | None:
    """Read which request a response claims to answer, before anything is verified.

    The result may only be used to look up the login attempt. validate_response() then checks the
    value again on the signed data.
    """
    root = parse_xml(message.xml, max_bytes=max_bytes)
    _expect_root(root, "Response")
    return root.get("InResponseTo")


def validate_response(
    message: InboundMessage,
    *,
    idp: IdPMetadata,
    policy: ReceiverPolicy,
    expected: ExpectedLogin | None,
    now: datetime,
) -> ValidatedLogin:
    """Validate a Response as described in Profiles 4.1.4.2 and 4.1.4.3.

    ``expected`` is None for a login that the identity provider started. Such a response must not
    claim to answer a request.
    """
    root = parse_xml(message.xml, max_bytes=policy.max_bytes)
    _expect_root(root, "Response")
    received = root
    response_signed = is_signed(root)
    if response_signed:
        root = verify_element(root, idp.certificates)
    covered = response_signed or message.authenticated
    if policy.require_signed_responses and not covered:
        msg = "the response is not signed"
        raise SignatureError(msg)

    _check_envelope(
        root,
        idp=idp,
        url=policy.acs_url,
        needs_issuer=response_signed,
        # Bindings 3.4.5.2 and 3.5.5.2. An artifact is resolved at an address that we chose.
        needs_destination=response_signed and not message.via_artifact,
    )
    _check_in_response_to(root, expected)
    status = _status(root)
    if status != (STATUS_SUCCESS,):
        message_element = optional_child(
            required_child(root, "samlp", "Status"), "samlp", "StatusMessage"
        )
        raise AuthnFailedError(
            status, None if message_element is None else text_of(message_element)
        )

    # The canonical copy lacks namespaces that only the assertion's own signature needs, so that one
    # is verified as it was received. Without one, only the copy is covered.
    assertion = _single_assertion(received, policy)
    if is_signed(assertion):
        assertion = verify_element(assertion, idp.certificates)
    elif policy.require_signed_assertions or not covered:
        msg = "the assertion is not signed"
        raise SignatureError(msg)
    elif response_signed:
        assertion = _single_assertion(root, policy)
    return _validate_assertion(assertion, idp=idp, policy=policy, expected=expected, now=now)


def _expect_root(root: Element, name: str) -> None:
    if root.tag != qname("samlp", name):
        msg = f"expected a {name} but received {local_name(root)}"
        raise MalformedMessageError(msg)


def _check_envelope(
    root: Element, *, idp: IdPMetadata, url: str, needs_issuer: bool, needs_destination: bool
) -> None:
    _check_version(root)
    required_attribute(root, "ID")
    parse_datetime(required_attribute(root, "IssueInstant"))
    destination = root.get("Destination")
    if destination != url and (destination or needs_destination):
        msg = f"the message is addressed to {destination!r} instead of {url!r}"
        raise ValidationError(msg)
    issuer = optional_child(root, "saml", "Issuer")
    if issuer is not None:
        _check_issuer(issuer, idp)
    elif needs_issuer or children(root, "saml", "EncryptedAssertion"):
        # Profiles 4.1.4.2 with errata E26 makes it mandatory in these cases.
        msg = f"{local_name(root)} does not contain Issuer"
        raise MalformedMessageError(msg)


def _check_version(element: Element) -> None:
    if element.get("Version") != "2.0":
        msg = f"{local_name(element)} has unsupported SAML version {element.get('Version')!r}"
        raise ValidationError(msg)


def _check_issuer(issuer: Element, idp: IdPMetadata) -> None:
    value = required_text(issuer)
    if value != idp.entity_id or issuer.get("Format", NAMEID_ENTITY) != NAMEID_ENTITY:
        msg = f"the message was issued by {value!r} instead of {idp.entity_id!r}"
        raise ValidationError(msg)


def _check_in_response_to(element: Element, expected: ExpectedLogin | None) -> None:
    actual = element.get("InResponseTo")
    wanted = None if expected is None else expected.request_id
    if actual != wanted:
        msg = f"{local_name(element)} answers request {actual!r} instead of {wanted!r}"
        raise ValidationError(msg)


def _status(root: Element) -> tuple[str, ...]:
    code = optional_child(required_child(root, "samlp", "Status"), "samlp", "StatusCode")
    codes = []
    while code is not None:
        codes.append(required_attribute(code, "Value"))
        code = optional_child(code, "samlp", "StatusCode")
    if not codes:
        msg = "Status does not contain StatusCode"
        raise MalformedMessageError(msg)
    return tuple(codes)


def _single_assertion(root: Element, policy: ReceiverPolicy) -> Element:
    plain = children(root, "saml", "Assertion")
    encrypted = children(root, "saml", "EncryptedAssertion")
    if len(plain) + len(encrypted) != 1:
        msg = f"expected one assertion but received {len(plain) + len(encrypted)}"
        raise ValidationError(msg)
    if plain:
        if policy.require_encrypted_assertions:
            msg = "the assertion is not encrypted"
            raise ValidationError(msg)
        return plain[0]
    return _decrypt(encrypted[0], "Assertion", policy)


def _decrypt(wrapper: Element, name: str, policy: ReceiverPolicy) -> Element:
    element = decrypt_element(
        wrapper,
        policy.keys,
        allow_cbc=policy.allow_cbc_encryption,
        max_bytes=policy.max_bytes,
    )
    if element.tag != qname("saml", name):
        msg = f"expected an encrypted {name} but found {local_name(element)}"
        raise MalformedMessageError(msg)
    return element


def _validate_assertion(
    assertion: Element,
    *,
    idp: IdPMetadata,
    policy: ReceiverPolicy,
    expected: ExpectedLogin | None,
    now: datetime,
) -> ValidatedLogin:
    _check_version(assertion)
    _check_issuer(required_child(assertion, "saml", "Issuer"), idp)
    issued_at = parse_datetime(required_attribute(assertion, "IssueInstant"))
    _check_age(issued_at, policy, now)

    subject = required_child(assertion, "saml", "Subject")
    _confirm_bearer(subject, policy, expected, now)
    _check_conditions(required_child(assertion, "saml", "Conditions"), policy, now)
    statement = _authn_statement(assertion, policy, expected, now)
    context = optional_child(
        required_child(statement, "saml", "AuthnContext"), "saml", "AuthnContextClassRef"
    )
    user = SAMLUser(
        name_id=_name_id(subject, policy),
        idp_entity_id=idp.entity_id,
        attributes=_attributes(assertion, policy),
        session_index=statement.get("SessionIndex"),
        authn_instant=parse_datetime(required_attribute(statement, "AuthnInstant")),
        authn_context=None if context is None else required_text(context),
        issued_at=issued_at,
        not_on_or_after=datetime_attribute(statement, "SessionNotOnOrAfter"),
    )
    return ValidatedLogin(
        user=user,
        assertion_id=required_attribute(assertion, "ID"),
        # The confirmation's own expiry would be too early if the assertion has several.
        replay_until=issued_at + policy.max_message_age + policy.clock_skew,
    )


def _check_age(issued_at: datetime, policy: ReceiverPolicy, now: datetime) -> None:
    if issued_at > now + policy.clock_skew:
        msg = f"the message was issued in the future, at {issued_at.isoformat()}"
        raise ValidationError(msg)
    if now >= issued_at + policy.max_message_age + policy.clock_skew:
        msg = f"the message is too old, it was issued at {issued_at.isoformat()}"
        raise ValidationError(msg)


def _expired(deadline: datetime, policy: ReceiverPolicy, now: datetime) -> bool:
    # Some providers use the last day of the year 9999, and nothing can be added to that.
    return now - policy.clock_skew >= deadline


def _confirm_bearer(
    subject: Element, policy: ReceiverPolicy, expected: ExpectedLogin | None, now: datetime
) -> None:
    """Require a bearer confirmation that is meant for us.

    An assertion may carry several confirmations, and one that fits is enough (Core 2.4.1).
    """
    failures = []
    for confirmation in children(subject, "saml", "SubjectConfirmation"):
        if confirmation.get("Method") != CM_BEARER:
            failures.append(f"method {confirmation.get('Method')!r} is not supported")
            continue
        try:
            data = required_child(confirmation, "saml", "SubjectConfirmationData")
            _check_confirmation_data(data, policy, expected, now)
        except (ValidationError, MalformedMessageError) as exc:
            failures.append(str(exc))
        else:
            return
    msg = f"no acceptable bearer confirmation ({'; '.join(failures) or 'none present'})"
    raise ValidationError(msg)


def _check_confirmation_data(
    data: Element, policy: ReceiverPolicy, expected: ExpectedLogin | None, now: datetime
) -> None:
    recipient = data.get("Recipient")
    if recipient != policy.acs_url:
        msg = f"the recipient is {recipient!r} instead of {policy.acs_url!r}"
        raise ValidationError(msg)
    # Not allowed here, but some providers send it anyway.
    not_before = datetime_attribute(data, "NotBefore")
    if not_before is not None and now + policy.clock_skew < not_before:
        msg = f"the confirmation is not valid before {not_before.isoformat()}"
        raise ValidationError(msg)
    expires = parse_datetime(required_attribute(data, "NotOnOrAfter"))
    if _expired(expires, policy, now):
        msg = f"the confirmation expired at {expires.isoformat()}"
        raise ValidationError(msg)
    _check_in_response_to(data, expected)


def _check_conditions(conditions: Element, policy: ReceiverPolicy, now: datetime) -> None:
    not_before = datetime_attribute(conditions, "NotBefore")
    if not_before is not None and now + policy.clock_skew < not_before:
        msg = f"the assertion is not valid before {not_before.isoformat()}"
        raise ValidationError(msg)
    not_on_or_after = datetime_attribute(conditions, "NotOnOrAfter")
    if not_on_or_after is not None and _expired(not_on_or_after, policy, now):
        msg = f"the assertion expired at {not_on_or_after.isoformat()}"
        raise ValidationError(msg)
    unknown = [local_name(node) for node in conditions if node.tag not in _KNOWN_CONDITIONS]
    if unknown:
        # A condition that cannot be evaluated makes the assertion unusable (Core 2.5.1.1).
        msg = f"the assertion has unknown conditions: {', '.join(unknown)}"
        raise ValidationError(msg)
    restrictions = children(conditions, "saml", "AudienceRestriction")
    if not restrictions:
        msg = "the assertion is not restricted to an audience"
        raise ValidationError(msg)
    for restriction in restrictions:
        audiences = [text_of(audience) for audience in children(restriction, "saml", "Audience")]
        if policy.entity_id not in audiences:
            msg = f"the assertion is intended for {audiences} instead of {policy.entity_id!r}"
            raise ValidationError(msg)


def _authn_statement(
    assertion: Element, policy: ReceiverPolicy, expected: ExpectedLogin | None, now: datetime
) -> Element:
    statements = children(assertion, "saml", "AuthnStatement")
    if len(statements) != 1:
        msg = f"expected one AuthnStatement but found {len(statements)}"
        raise ValidationError(msg)
    statement = statements[0]
    ends = datetime_attribute(statement, "SessionNotOnOrAfter")
    if ends is not None and _expired(ends, policy, now):
        msg = f"the provider's session ended at {ends.isoformat()}"
        raise ValidationError(msg)
    authn_instant = parse_datetime(required_attribute(statement, "AuthnInstant"))
    if (
        expected is not None
        and expected.force_authn
        and authn_instant < expected.issued_at - policy.clock_skew
    ):
        msg = "the provider did not reauthenticate the user although it was asked to"
        raise ValidationError(msg)
    contexts = policy.authn_contexts if expected is None else expected.authn_contexts
    if contexts:
        context = required_child(statement, "saml", "AuthnContext")
        class_ref = optional_child(context, "saml", "AuthnContextClassRef")
        actual = None if class_ref is None else text_of(class_ref)
        if actual not in contexts:
            msg = f"authentication context {actual!r} is not one of those requested"
            raise ValidationError(msg)
    return statement


def _name_id(parent: Element, policy: ReceiverPolicy) -> NameID | None:
    plain = optional_child(parent, "saml", "NameID")
    encrypted = optional_child(parent, "saml", "EncryptedID")
    if plain is not None and encrypted is not None:
        msg = f"{local_name(parent)} contains more than one identifier"
        raise MalformedMessageError(msg)
    if encrypted is not None:
        plain = _decrypt(encrypted, "NameID", policy)
    if plain is None:
        return None
    required_text(plain)
    return NameID(
        # Exactly as it was signed, because "admin " is not the same user as "admin".
        value=plain.text or "",
        format=plain.get("Format"),
        name_qualifier=plain.get("NameQualifier"),
        sp_name_qualifier=plain.get("SPNameQualifier"),
        sp_provided_id=plain.get("SPProvidedID"),
    )


def _attributes(assertion: Element, policy: ReceiverPolicy) -> dict[str, tuple[str, ...]]:
    attributes: dict[str, tuple[str, ...]] = {}
    for statement in children(assertion, "saml", "AttributeStatement"):
        for node in statement:
            if node.tag == qname("saml", "EncryptedAttribute"):
                element = _decrypt(node, "Attribute", policy)
            elif node.tag == qname("saml", "Attribute"):
                element = node
            else:
                msg = f"AttributeStatement contains unexpected {local_name(node)}"
                raise MalformedMessageError(msg)
            name = required_attribute(element, "Name")
            values = [
                text
                for value in children(element, "saml", "AttributeValue")
                if (text := _attribute_value(value)) is not None
            ]
            attributes[name] = (*attributes.get(name, ()), *values)
    return attributes


def _attribute_value(value: Element) -> str | None:
    if value.get(f"{{{NS_XSI}}}nil") in {"true", "1"}:
        return None
    if len(value) == 0:
        return value.text or ""
    # eduPersonTargetedID wraps its value in a NameID. Other structured values have no agreed
    # meaning as text, so they are skipped rather than flattened into something misleading.
    if len(value) == 1 and value[0].tag == f"{{{NS_SAML}}}NameID" and len(value[0]) == 0:
        return value[0].text or ""
    return None


def _verify_logout(
    message: InboundMessage,
    name: str,
    *,
    idp: IdPMetadata,
    policy: ReceiverPolicy,
    now: datetime,
    by_soap: bool = False,
) -> tuple[Element, datetime]:
    """Authenticate a logout message by either its URL signature or its XML signature."""
    root = parse_xml(message.xml, max_bytes=policy.max_bytes)
    _expect_root(root, name)
    if not message.verify_detached(idp.certificates):
        root = verify_element(root, idp.certificates)
    _check_envelope(
        root,
        idp=idp,
        url=policy.slo_soap_url if by_soap else policy.slo_url,
        needs_issuer=True,
        needs_destination=not by_soap,
    )
    issued_at = parse_datetime(required_attribute(root, "IssueInstant"))
    _check_age(issued_at, policy, now)
    return root, issued_at


def validate_logout_request(
    message: InboundMessage,
    *,
    idp: IdPMetadata,
    policy: ReceiverPolicy,
    now: datetime,
    by_soap: bool = False,
) -> LogoutRequest:
    """Validate a LogoutRequest sent by the identity provider (Profiles 4.4.4.1)."""
    root, issued_at = _verify_logout(
        message, "LogoutRequest", idp=idp, policy=policy, now=now, by_soap=by_soap
    )
    expires = datetime_attribute(root, "NotOnOrAfter")
    if expires is not None and _expired(expires, policy, now):
        msg = f"the logout request expired at {expires.isoformat()}"
        raise ValidationError(msg)
    name_id = _name_id(root, policy)
    if name_id is None:
        msg = "LogoutRequest does not identify a user"
        raise MalformedMessageError(msg)
    if name_id.sp_name_qualifier not in {None, policy.entity_id}:
        # Without this, another application could pass on a request that was meant for it.
        msg = f"the logout request is about a user of {name_id.sp_name_qualifier!r}"
        raise ValidationError(msg)
    return LogoutRequest(
        request_id=required_attribute(root, "ID"),
        issued_at=issued_at,
        name_id=name_id,
        session_indexes=tuple(
            required_text(index) for index in children(root, "samlp", "SessionIndex")
        ),
    )


def validate_logout_response(
    message: InboundMessage, *, idp: IdPMetadata, policy: ReceiverPolicy, now: datetime
) -> LogoutResponse:
    """Validate a LogoutResponse. The caller must check that it answers a known request."""
    root, _ = _verify_logout(message, "LogoutResponse", idp=idp, policy=policy, now=now)
    return LogoutResponse(required_attribute(root, "InResponseTo"), _status(root))


def validate_artifact_response(
    data: bytes, *, idp: IdPMetadata, policy: ReceiverPolicy, request_id: str, now: datetime
) -> InboundMessage:
    """Take the Response out of an ArtifactResponse (Core 3.5.2).

    The Response still has to be validated. If the ArtifactResponse was signed, that signature
    counts as one around the Response.
    """
    root = parse_xml(data, max_bytes=policy.max_bytes)
    _expect_root(root, "ArtifactResponse")
    signed = is_signed(root)
    if signed:
        root = verify_element(root, idp.certificates)
    _check_envelope(root, idp=idp, url=policy.acs_url, needs_issuer=signed, needs_destination=False)
    _check_age(parse_datetime(required_attribute(root, "IssueInstant")), policy, now)
    if root.get("InResponseTo") != request_id:
        msg = f"ArtifactResponse answers {root.get('InResponseTo')!r} instead of {request_id!r}"
        raise ValidationError(msg)
    status = _status(root)
    if status != (STATUS_SUCCESS,):
        msg = f"the artifact could not be resolved: {' / '.join(status)}"
        raise ValidationError(msg)
    response = optional_child(root, "samlp", "Response")
    if response is None:
        # Providers answer like this for artifacts that are unknown, expired or used.
        msg = "the provider has no response for the artifact"
        raise ValidationError(msg)
    return InboundMessage(
        "SAMLResponse", serialize(response), via_artifact=True, authenticated=signed
    )
