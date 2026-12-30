"""FastAPI integration: routes, dependencies, sessions and cookies."""

import hashlib
import hmac
import json
import logging
import math
import re
import secrets
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Final, TypeVar
from urllib.parse import quote

import httpx
import pydantic
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.security import APIKeyCookie

from . import soap
from .bindings import (
    FORM_HEADERS,
    Artifact,
    InboundMessage,
    MessageField,
    parse_artifact,
    parse_form,
    parse_redirect,
    post_form,
    redirect_url,
)
from .constants import BINDING_ARTIFACT, BINDING_POST, BINDING_REDIRECT
from .errors import (
    AuthnFailedError,
    BackChannelError,
    ConfigurationError,
    MalformedMessageError,
    MetadataError,
    ReplayError,
    SAMLError,
    StoreError,
    UntrustedSignatureError,
    ValidationError,
    for_log,
)
from .http import exchange
from .messages import (
    build_artifact_resolve,
    build_authn_request,
    build_logout_request,
    build_logout_response,
)
from .metadata import (
    IdPMetadata,
    MetadataSource,
    RemoteMetadata,
    SPDescription,
    StaticMetadata,
    build_sp_metadata,
    parse_idp_metadata,
)
from .models import SAMLUser
from .settings import SAML2Settings, is_safe_path
from .signature import sign_element
from .store import MemoryStore, Store
from .validation import (
    ExpectedLogin,
    LogoutRequest,
    ReceiverPolicy,
    peek_in_response_to,
    validate_artifact_response,
    validate_logout_request,
    validate_logout_response,
    validate_response,
)
from .xml import Element, new_id, serialize

logger = logging.getLogger(__name__)

T = TypeVar("T")
LoginHook = Callable[[Request, SAMLUser], Awaitable[None]]
ErrorHook = Callable[[Request, SAMLError], Awaitable[Response]]
UserDependency = Callable[..., Awaitable[SAMLUser]]
OptionalUserDependency = Callable[..., Awaitable[SAMLUser | None]]

_NO_STORE: Final = {"Cache-Control": "no-cache, no-store", "Pragma": "no-cache"}
_METADATA_TYPE: Final = "application/samlmetadata+xml"
_FORM_TYPE: Final = "application/x-www-form-urlencoded"
_SOAP_TYPE: Final = "text/xml"
_BROWSER_TOKEN: Final = re.compile(r"[A-Za-z0-9_-]{43}")
# Scopes of a recorded logout. The third one is a list with one session index.
_ALL_SESSIONS: Final = "all"
_ANY_SESSION: Final = "any"
_LOGOUT_LIFETIME: Final = timedelta(minutes=5)


class _PendingLogin(pydantic.BaseModel):
    """A login that was sent to the identity provider and has not come back yet."""

    browser: str
    idp_entity_id: str
    acs_url: str
    issued_at: datetime
    return_path: str
    force_authn: bool
    authn_contexts: tuple[str, ...]
    previous_session: str | None = None
    """Key of the session that the new one replaces."""


class _PendingLogout(pydantic.BaseModel):
    """A logout that was sent to the identity provider and has not been answered yet."""

    idp_entity_id: str
    name_id: str
    session_index: str | None
    issued_at: int


class SAML2Client:
    """A SAML 2.0 service provider for a FastAPI application.

    Include :attr:`router` in the application and protect routes with one of the dependencies::

        saml = SAML2Client(SAML2Settings(base_url=..., idp_metadata_url=...))
        app.include_router(saml.router)

        @app.get("/me")
        async def me(user: Annotated[SAMLUser, Depends(saml.require_user)]):
            return user.get("mail")
    """

    router: APIRouter
    """Serves ``/login``, ``/acs``, ``/logout``, ``/slo`` and ``/metadata`` under the prefix."""

    optional_user: OptionalUserDependency
    """Dependency that returns the signed-in user, or None."""

    require_user: UserDependency
    """Dependency that returns the signed-in user, or responds with 401. Suits APIs."""

    require_login: UserDependency
    """Dependency that returns the signed-in user, or sends the browser to sign in. Suits pages."""

    def __init__(
        self,
        settings: SAML2Settings,
        *,
        store: Store | None = None,
        on_login: LoginHook | None = None,
        on_error: ErrorHook | None = None,
        http_client: httpx.AsyncClient | None = None,
        metadata_source: MetadataSource | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        """Create a client.

        Args:
            settings: The configuration.
            store: Where to keep state. The default works only for a single process.
            on_login: Called with the user before the session is created, for example to update a
                database. Raise ``HTTPException`` to refuse the login.
            on_error: Turns an error at one of the SAML endpoints into a response. The default
                raises ``HTTPException`` with a generic message. The exception's own text is for
                logs, not for users.
            http_client: Client for fetching metadata and resolving artifacts, for example to go
                through a proxy or to present a TLS client certificate.
            metadata_source: Replaces the metadata settings with a custom source.
            clock: Returns the current time as an aware datetime.

        """
        self.settings = settings
        self._store = MemoryStore() if store is None else store
        self._on_login = on_login
        self._on_error = on_error
        self._clock = clock
        self._http_client = http_client
        self._provider = settings.idp_entity_id or settings.idp_metadata_url or ""
        self._metadata = metadata_source or self._configured_metadata(http_client)
        self._entity_id = settings.effective_entity_id
        self._policy = ReceiverPolicy(
            entity_id=self._entity_id,
            acs_url=settings.url("/acs"),
            slo_url=settings.url("/slo"),
            slo_soap_url=settings.url("/slo/soap"),
            keys=settings.keys,
            require_signed_assertions=settings.require_signed_assertions,
            require_signed_responses=settings.require_signed_responses,
            require_encrypted_assertions=settings.require_encrypted_assertions,
            allow_cbc_encryption=settings.allow_cbc_encryption,
            authn_contexts=settings.authn_contexts,
            clock_skew=settings.clock_skew,
            max_message_age=settings.max_message_age,
            max_bytes=settings.max_message_bytes,
        )
        prefix = "__Host-" if settings.secure_cookies else ""
        name = settings.effective_cookie_name
        self._session_cookie = f"{prefix}{name}_session"
        self._browser_cookie = f"{prefix}{name}_login"
        self._default_return_path = settings.default_return_path or settings.home_path
        self._post_logout_path = settings.post_logout_path or settings.home_path
        self._build_dependencies()
        self.router = self._build_router()

    def _configured_metadata(self, http_client: httpx.AsyncClient | None) -> MetadataSource:
        settings = self.settings
        if settings.idp_metadata_xml is not None:
            xml = settings.idp_metadata_xml
            metadata = parse_idp_metadata(
                xml.encode() if isinstance(xml, str) else xml,
                entity_id=settings.idp_entity_id,
                signing_certificates=settings.idp_metadata_certificates,
                max_bytes=settings.max_metadata_bytes,
            )
            self._provider = metadata.entity_id
            return StaticMetadata(metadata, clock=self._clock)
        return RemoteMetadata(
            settings.idp_metadata_url or "",
            clock=self._clock,
            entity_id=settings.idp_entity_id,
            signing_certificates=settings.idp_metadata_certificates,
            refresh_interval=settings.metadata_refresh_interval,
            max_bytes=settings.max_metadata_bytes,
            http_client=http_client,
        )

    # Dependencies

    def _build_dependencies(self) -> None:
        cookie = APIKeyCookie(
            name=self._session_cookie,
            scheme_name=f"{self.settings.effective_cookie_name}_session",
            description=f"Session cookie. Sign in at `{self.settings.prefix}/login`.",
            auto_error=False,
        )

        async def optional_user(
            request: Request, token: Annotated[str | None, Depends(cookie)] = None
        ) -> SAMLUser | None:
            try:
                return await self._load_session(token)
            except StoreError as exc:
                _log_failure(request, exc)
                raise HTTPException(503, "Sessions are not available at the moment.") from exc

        async def require_user(
            user: Annotated[SAMLUser | None, Depends(optional_user)],
        ) -> SAMLUser:
            if user is None:
                raise HTTPException(401, "Not authenticated")
            return user

        async def require_login(
            request: Request, user: Annotated[SAMLUser | None, Depends(optional_user)]
        ) -> SAMLUser:
            if user is not None:
                return user
            if request.method not in {"GET", "HEAD"}:
                raise HTTPException(401, "Not authenticated")
            url = self.login_url(_requested_path(request))
            raise HTTPException(303, headers={"Location": url, **_NO_STORE})

        self.optional_user = optional_user
        self.require_user = require_user
        self.require_login = require_login

    def require_attribute(self, name: str, *any_of: str) -> UserDependency:
        """Create a dependency that also checks an attribute, for example a role.

        The user passes if the attribute has at least one of the given values or, without any
        values, if it is present at all. Others receive a 403 response. Names work as in
        :meth:`SAMLUser.get_all`.
        """
        allowed = frozenset(any_of)

        async def require_attribute(
            user: Annotated[SAMLUser, Depends(self.require_user)],
        ) -> SAMLUser:
            values = user.get_all(name)
            if not values or (allowed and allowed.isdisjoint(values)):
                raise HTTPException(403, "Not allowed")
            return user

        return require_attribute

    def login_url(self, return_path: str | None = None) -> str:
        """Return the URL that starts a login and comes back to ``return_path`` afterwards."""
        url = self.settings.url("/login")
        return url if return_path is None else f"{url}?return_to={quote(return_path, safe='/')}"

    # Routes

    def _build_router(self) -> APIRouter:
        router = APIRouter(prefix=self.settings.prefix, tags=["SAML"])

        @router.get(
            "/login", summary="Start signing in", response_class=RedirectResponse, status_code=303
        )
        async def login(request: Request, return_to: str | None = None) -> Response:
            return await self.start_login(request, return_path=return_to)

        @router.api_route(
            "/acs",
            methods=["GET", "POST"] if self._uses_artifacts else ["POST"],
            summary="Receive a SAML response",
            include_in_schema=False,
        )
        async def acs(request: Request) -> Response:
            try:
                return await self._finish_login(request)
            except SAMLError as exc:
                return await self._fail(request, exc)

        self._add_logout_routes(router)

        @router.get("/metadata", summary="Service provider metadata", response_class=Response)
        async def metadata() -> Response:
            return Response(self.metadata(), media_type=_METADATA_TYPE)

        return router

    def _add_logout_routes(self, router: APIRouter) -> None:
        # POST only. The session cookie is SameSite=Lax, so another site cannot trigger a logout.
        @router.post(
            "/logout", summary="Sign out", response_class=RedirectResponse, status_code=303
        )
        async def logout(request: Request) -> Response:
            try:
                return await self._start_logout(request)
            except SAMLError as exc:
                return await self._fail(request, exc)

        @router.api_route(
            "/slo", methods=["GET", "POST"], summary="Single logout", include_in_schema=False
        )
        async def slo(request: Request) -> Response:
            try:
                return await self._receive_logout(request)
            except SAMLError as exc:
                return await self._fail(request, exc)

        if self._has_back_channel:

            @router.post("/slo/soap", summary="Back-channel logout", include_in_schema=False)
            async def slo_soap(request: Request) -> Response:
                return await self._receive_soap_logout(request)

    def metadata(self) -> bytes:
        """Return the service provider metadata to register with the identity provider."""
        settings = self.settings
        description = SPDescription(
            entity_id=self._entity_id,
            acs_url=self._policy.acs_url,
            slo_url=self._policy.slo_url,
            slo_soap_url=self._policy.slo_soap_url if self._has_back_channel else None,
            accept_artifacts=self._uses_artifacts,
            keys=settings.keys,
            authn_requests_signed=self._signs_requests,
            want_assertions_signed=settings.require_signed_assertions,
            allow_cbc_encryption=settings.allow_cbc_encryption,
            publish_encryption_keys=settings.publish_encryption_keys,
            name_id_format=settings.name_id_format,
            display_name=settings.display_name,
            organization=settings.organization,
            contacts=settings.contacts,
            requested_attributes=settings.requested_attributes,
        )
        return build_sp_metadata(
            description, sign_with=settings.keys[0] if settings.sign_metadata else None
        )

    @property
    def _uses_artifacts(self) -> bool:
        return self.settings.response_binding == "artifact"

    @property
    def _has_back_channel(self) -> bool:
        # The answer to a logout has to be signed.
        return self.settings.back_channel_logout and bool(self.settings.keys)

    @property
    def _signs_requests(self) -> bool:
        configured = self.settings.sign_authn_requests
        return bool(self.settings.keys) if configured is None else configured

    async def _fail(self, request: Request, exc: SAMLError) -> Response:
        _log_failure(request, exc)
        if self._on_error is not None:
            return await self._on_error(request, exc)
        if isinstance(exc, AuthnFailedError):
            raise HTTPException(403, "The identity provider did not sign you in.") from exc
        if isinstance(exc, BackChannelError | MetadataError | ConfigurationError | StoreError):
            raise HTTPException(503, "Signing in is not possible at the moment.") from exc
        raise HTTPException(400, "The message was not accepted. Try signing in again.") from exc

    # Login

    async def start_login(
        self,
        request: Request,
        *,
        return_path: str | None = None,
        force_authn: bool | None = None,
        authn_contexts: tuple[str, ...] | None = None,
        is_passive: bool = False,
    ) -> Response:
        """Send the browser to the identity provider.

        The router's ``/login`` calls this. Call it from your own route to vary the options, for
        example to demand multi-factor authentication before a sensitive action. A
        ``return_path`` that would leave this site is replaced by the default. Problems are
        handled as described for ``on_error``.
        """
        settings = self.settings
        try:
            return await self._start_login(
                request,
                return_path=return_path,
                force_authn=settings.force_authn if force_authn is None else force_authn,
                contexts=settings.authn_contexts if authn_contexts is None else authn_contexts,
                is_passive=is_passive,
            )
        except SAMLError as exc:
            return await self._fail(request, exc)

    async def _start_login(
        self,
        request: Request,
        *,
        return_path: str | None,
        force_authn: bool,
        contexts: tuple[str, ...],
        is_passive: bool,
    ) -> Response:
        settings = self.settings
        idp = await self._metadata.get()
        if idp.want_authn_requests_signed and not self._signs_requests:
            msg = "the identity provider requires signed requests, but signing is not configured"
            raise ConfigurationError(msg)
        binding, destination = self._sso_destination(idp)
        now = self._clock()
        # Reusing the cookie lets logins in several tabs finish independently.
        browser = request.cookies.get(self._browser_cookie, "")
        if not _BROWSER_TOKEN.fullmatch(browser):
            browser = secrets.token_urlsafe(32)
        old_token = request.cookies.get(self._session_cookie)
        pending = _PendingLogin(
            browser=_digest(browser),
            idp_entity_id=idp.entity_id,
            acs_url=self._policy.acs_url,
            issued_at=now,
            return_path=return_path
            if return_path is not None and is_safe_path(return_path)
            else self._default_return_path,
            force_authn=force_authn,
            authn_contexts=contexts,
            # The response is a cross-site POST, which doesn't have the session cookie.
            previous_session=self._session_key(old_token) if old_token else None,
        )
        request_id = new_id()
        lifetime = _seconds(settings.login_lifetime)
        await self._store.set(
            _key("login", request_id), pending.model_dump_json().encode(), lifetime
        )
        message = build_authn_request(
            request_id=request_id,
            now=now,
            destination=destination,
            issuer=self._entity_id,
            acs_url=self._policy.acs_url,
            response_binding=BINDING_ARTIFACT if self._uses_artifacts else BINDING_POST,
            name_id_format=settings.name_id_format,
            authn_contexts=contexts,
            force_authn=force_authn,
            is_passive=is_passive,
            request_attributes=bool(settings.requested_attributes),
        )
        response = self._send(
            binding,
            destination,
            "SAMLRequest",
            message,
            signed=self._signs_requests,
            # It comes back next to the artifact and says which login that belongs to.
            relay_state=request_id if self._uses_artifacts else None,
        )
        # The response arrives as a cross-site POST, and browsers only attach cookies to those if
        # they are marked SameSite=None. That requires Secure, which works on http://localhost too.
        response.set_cookie(
            self._browser_cookie,
            browser,
            max_age=lifetime,
            path="/",
            secure=True,
            httponly=True,
            samesite="none",
        )
        return response

    def _sso_destination(self, idp: IdPMetadata) -> tuple[str, str]:
        wanted = {"redirect": (BINDING_REDIRECT,), "post": (BINDING_POST,)}.get(
            self.settings.authn_request_binding or "", (BINDING_REDIRECT, BINDING_POST)
        )
        for binding in wanted:
            if endpoint := idp.sso_endpoint(binding):
                return binding, endpoint.location
        msg = "the identity provider does not support the configured request binding"
        raise ConfigurationError(msg)

    async def _finish_login(self, request: Request) -> Response:
        data = await self._read_fields(request)
        idp = await self._metadata.get()
        artifact = parse_artifact(data) if self._uses_artifacts else None
        if artifact is not None:
            message = await self._resolve(request, artifact, idp)
        elif request.method == "GET":
            msg = "only artifacts may be delivered in a URL"
            raise MalformedMessageError(msg)
        else:
            message = parse_form(data)
        if message.kind != "SAMLResponse":
            msg = "the assertion consumer service only accepts responses"
            raise MalformedMessageError(msg)
        request_id = peek_in_response_to(message, max_bytes=self._policy.max_bytes)
        pending = await self._pending_login(request, request_id, idp)
        expected = None
        if pending is not None and request_id is not None:
            expected = ExpectedLogin(
                request_id=request_id,
                issued_at=pending.issued_at,
                authn_contexts=pending.authn_contexts,
                force_authn=pending.force_authn,
            )
        now = self._clock()
        login = await self._verify(
            idp,
            lambda idp: validate_response(
                message, idp=idp, policy=self._policy, expected=expected, now=now
            ),
        )
        # Both markers are claimed only after validation, so a forged response cannot use up a
        # login that is still in progress. Both operations are atomic, so concurrent copies of a
        # valid response produce one session.
        if request_id is not None and await self._store.pop(_key("login", request_id)) is None:
            msg = f"login {request_id!r} was completed by another response"
            raise ReplayError(msg)
        used = _key("used", idp.entity_id, login.assertion_id)
        # Another worker's clock may be behind by as much as the skew, and this one ahead.
        margin = 2 * self.settings.clock_skew
        if not await self._store.add(used, b"1", _seconds(login.replay_until - now + margin)):
            msg = f"assertion {login.assertion_id!r} was used before"
            raise ReplayError(msg)
        # A request that stalled until the record of an earlier use expired gets this far, so the
        # deadline has to be checked again now that the record is in place.
        if self._clock() >= login.replay_until:
            msg = f"assertion {login.assertion_id!r} expired while it was being processed"
            raise ValidationError(msg)
        if await self._is_revoked(login.user):
            msg = "the identity provider logged the user out before the assertion arrived"
            raise ValidationError(msg)
        return await self._create_session(request, login.user, pending)

    async def _create_session(
        self, request: Request, user: SAMLUser, pending: _PendingLogin | None
    ) -> Response:
        if self._on_login is not None:
            await self._on_login(request, user)

        # Only now, because the hook can take a while and must not lengthen the session.
        lifetime = self._session_seconds(user, self._clock())
        if pending is not None and pending.previous_session is not None:
            await self._store.pop(pending.previous_session)
        token = secrets.token_urlsafe(32)
        await self._store.set(self._session_key(token), user.model_dump_json().encode(), lifetime)
        path = self._default_return_path if pending is None else pending.return_path
        response = RedirectResponse(path, status_code=303, headers=_NO_STORE)
        response.set_cookie(
            self._session_cookie,
            token,
            max_age=lifetime,
            path="/",
            secure=self.settings.secure_cookies,
            httponly=True,
            samesite="lax",
        )
        return response

    async def _resolve(
        self, request: Request, artifact: Artifact, idp: IdPMetadata
    ) -> InboundMessage:
        """Fetch the message that an artifact stands for (Profiles 5.2)."""
        # All of this comes before anything is sent. Otherwise, anyone could make this server send
        # as many requests as they like.
        solicited = not self.settings.allow_unsolicited
        if solicited:
            await self._pending_login(request, artifact.relay_state, idp)
        url = idp.artifact_service(artifact.endpoint_index)
        if url is not None and self.settings.secure_cookies and not url.startswith("https:"):
            # Metadata may only point at this machine during development.
            url = None
        if not artifact.is_from(idp.entity_id) or url is None:
            msg = "the artifact was not issued by the identity provider"
            raise ValidationError(msg)
        if solicited and not await self._store.add(
            _key("resolved", artifact.relay_state or ""),
            b"1",
            _seconds(self.settings.login_lifetime),
        ):
            msg = "an artifact was already resolved for this login"
            raise ReplayError(msg)
        request_id = new_id()
        resolve = build_artifact_resolve(
            request_id=request_id,
            now=self._clock(),
            destination=url,
            issuer=self._entity_id,
            artifact=artifact.value,
        )
        key = self.settings.keys[0]
        limit = self._policy.max_bytes
        answer = await exchange(
            self._http_client,
            "POST",
            url,
            content=soap.wrap(sign_element(resolve, key, key.signature_algorithm)),
            headers=soap.REQUEST_HEADERS,
            max_bytes=limit,
        )
        now = self._clock()
        return await self._verify(
            idp,
            lambda idp: validate_artifact_response(
                soap.unwrap(answer, max_bytes=limit),
                idp=idp,
                policy=self._policy,
                request_id=request_id,
                now=now,
            ),
        )

    async def _verify(self, idp: IdPMetadata, check: Callable[[IdPMetadata], T]) -> T:
        """Run a check and, if a signature fails, once more with the provider's latest keys."""
        try:
            return check(idp)
        except UntrustedSignatureError:
            latest = await self._metadata.get(keys_failed=True)
            if latest.certificates == idp.certificates or latest.entity_id != idp.entity_id:
                raise
            return check(latest)

    async def _pending_login(
        self, request: Request, request_id: str | None, idp: IdPMetadata
    ) -> _PendingLogin | None:
        """Find the login a response belongs to and check that this browser started it."""
        if request_id is None:
            if self.settings.allow_unsolicited:
                return None
            msg = "the response does not answer a request, and unsolicited ones are disabled"
            raise ValidationError(msg)
        stored = await self._store.get(_key("login", request_id))
        if stored is None:
            msg = f"login {request_id!r} is unknown, expired or already complete"
            raise ReplayError(msg)
        pending = _PendingLogin.model_validate_json(stored)
        browser = request.cookies.get(self._browser_cookie, "")
        if not hmac.compare_digest(_digest(browser), pending.browser):
            msg = "the login was started in a different browser, or cookies are blocked"
            raise ValidationError(msg)
        if (pending.idp_entity_id, pending.acs_url) != (idp.entity_id, self._policy.acs_url):
            msg = "the login was started with a different identity provider"
            raise ValidationError(msg)
        return pending

    def _session_seconds(self, user: SAMLUser, now: datetime) -> int:
        lifetime = self.settings.session_lifetime
        if user.not_on_or_after is not None:
            # A provider clock that runs behind may have ended the session within the skew.
            lifetime = min(lifetime, user.not_on_or_after - now + self.settings.clock_skew)
            if lifetime <= timedelta(0):
                msg = "the provider's session ended while the login was being processed"
                raise ValidationError(msg)
        return _seconds(lifetime)

    # Sessions

    def _session_key(self, token: str) -> str:
        # Tied to this client, so that a session from one provider is worth nothing at a client
        # that trusts another one, even if both share a store. The provider is part of it so that
        # its sessions end when this client is switched to another one.
        return _key("session", self._policy.acs_url, self._provider, token)

    def _logout_key(self, idp_entity_id: str, name_id: str, scope: str | list[str]) -> str:
        # Tied to this client as well. Another one may keep its records for less time, and its
        # provider has no say over sessions here.
        return _key("logged-out", self._policy.acs_url, idp_entity_id, name_id, scope)

    async def _load_session(self, token: str | None) -> SAMLUser | None:
        if not token:
            return None
        stored = await self._store.get(self._session_key(token))
        if stored is None:
            return None
        try:
            user = SAMLUser.model_validate_json(stored)
        except pydantic.ValidationError:
            # Written by an incompatible version of this library. Signing in again fixes it.
            return None
        return None if await self._is_revoked(user) else user

    async def _is_revoked(self, user: SAMLUser) -> bool:
        """Whether the identity provider ended the session this user belongs to.

        Logouts are recorded by time instead of deleting sessions. That also covers sessions that
        are being created at the same moment and assertions still on their way, which must be
        refused too (Core 3.7.3.1).
        """
        if user.name_id is None:
            return False
        # A session without an index cannot be told apart from the one being ended, so any logout
        # of its user ends it.
        session = _ANY_SESSION if user.session_index is None else [user.session_index]
        for scope in (_ALL_SESSIONS, session):
            key = self._logout_key(user.idp_entity_id, user.name_id.value, scope)
            logged_out_at = await self._store.get(key)
            if logged_out_at is not None and int(logged_out_at) >= _epoch(user.issued_at):
                return True
        return False

    async def _revoke(
        self, idp_entity_id: str, name_id: str, session_indexes: Sequence[str], issued_at: int
    ) -> None:
        settings = self.settings
        # Long enough to outlive every session and every assertion that the logout applies to.
        ttl = _seconds(
            settings.session_lifetime + settings.max_message_age + 3 * settings.clock_skew
        )
        indexes = [[index] for index in session_indexes]
        for scope in [_ANY_SESSION, *indexes] if indexes else [_ALL_SESSIONS]:
            key = self._logout_key(idp_entity_id, name_id, scope)
            await self._store.set_max(key, issued_at, ttl)

    async def _revoke_requested(self, idp: IdPMetadata, request: LogoutRequest) -> None:
        await self._revoke(
            idp.entity_id,
            request.name_id.value,
            request.session_indexes,
            _epoch(request.issued_at),
        )

    # Logout

    async def _start_logout(self, request: Request) -> Response:
        """End the local session, then the one at the identity provider if that is possible."""
        token = request.cookies.get(self._session_cookie)
        user = await self._load_session(token)
        if token:
            await self._store.pop(self._session_key(token))
        try:
            response = None if user is None else await self._request_logout(user)
        except MetadataError as exc:
            logger.warning("Single logout skipped: %s", exc)
            response = None
        if response is None:
            response = self._logged_out()
        if token:
            # A form on another site gets here without the cookie, and must not remove it either.
            self._delete_session_cookie(response)
        return response

    async def _request_logout(self, user: SAMLUser) -> Response | None:
        idp = await self._metadata.get()
        endpoint = idp.slo_endpoint(BINDING_REDIRECT, BINDING_POST)
        if (
            endpoint is None
            or user.name_id is None
            or user.idp_entity_id != idp.entity_id
            or not self.settings.keys
        ):
            return None
        request_id = new_id()
        now = self._clock()
        pending = _PendingLogout(
            idp_entity_id=idp.entity_id,
            name_id=user.name_id.value,
            session_index=user.session_index,
            issued_at=_epoch(now),
        )
        await self._store.set(
            _key("logout", request_id),
            pending.model_dump_json().encode(),
            _seconds(_LOGOUT_LIFETIME),
        )
        message = build_logout_request(
            request_id=request_id,
            now=now,
            not_on_or_after=now + _LOGOUT_LIFETIME,
            destination=endpoint.location,
            issuer=self._entity_id,
            name_id=user.name_id,
            session_index=user.session_index,
        )
        return self._send(endpoint.binding, endpoint.location, "SAMLRequest", message, signed=True)

    async def _receive_logout(self, request: Request) -> Response:
        if request.method == "GET":
            query = request.scope["query_string"]
            message = parse_redirect(query, max_bytes=self._policy.max_bytes)
            bindings = (BINDING_REDIRECT, BINDING_POST)
        else:
            message = await self._read_form(request)
            bindings = (BINDING_POST, BINDING_REDIRECT)
        idp = await self._metadata.get()
        if message.kind == "SAMLResponse":
            response = await self._finish_logout(message, idp)
        else:
            response = await self._answer_logout(message, idp, bindings)
        token = request.cookies.get(self._session_cookie)
        if token and await self._load_session(token) is None:
            self._delete_session_cookie(response)
        return response

    async def _receive_soap_logout(self, request: Request) -> Response:
        """End a session without the user's browser (Profiles 4.4.3.2)."""
        try:
            data = await self._read_body(request, _SOAP_TYPE, 2 * self._policy.max_bytes)
            message = InboundMessage(
                "SAMLRequest", soap.unwrap(data, max_bytes=self._policy.max_bytes)
            )
            idp = await self._metadata.get()
            now = self._clock()
            logout = await self._verify(
                idp,
                lambda idp: validate_logout_request(
                    message, idp=idp, policy=self._policy, now=now, by_soap=True
                ),
            )
            await self._revoke_requested(idp, logout)
        except SAMLError as exc:
            _log_failure(request, exc)
            body, status = soap.fault("The request was not accepted."), 500
        else:
            key = self.settings.keys[0]
            answer = build_logout_response(
                response_id=new_id(),
                now=now,
                destination=None,
                issuer=self._entity_id,
                in_response_to=logout.request_id,
            )
            body, status = soap.wrap(sign_element(answer, key, key.signature_algorithm)), 200
        return Response(body, status, headers=_NO_STORE, media_type=soap.CONTENT_TYPE)

    async def _finish_logout(self, message: InboundMessage, idp: IdPMetadata) -> Response:
        now = self._clock()
        answer = await self._verify(
            idp,
            lambda idp: validate_logout_response(message, idp=idp, policy=self._policy, now=now),
        )
        stored = await self._store.pop(_key("logout", answer.in_response_to))
        if stored is None:
            msg = f"logout {answer.in_response_to!r} is unknown, expired or already complete"
            raise ReplayError(msg)
        if not answer.succeeded:
            logger.warning("Single logout was incomplete: %s", " / ".join(answer.status))
        try:
            pending = _PendingLogout.model_validate_json(stored)
        except pydantic.ValidationError:
            # Written by an incompatible version of this library.
            return self._logged_out()
        if answer.provider_session_ended and pending.session_index is not None:
            # Nothing else that came from the provider's session may go on here. Its clock may be
            # ahead, and a session that starts later has another index.
            await self._revoke(
                pending.idp_entity_id,
                pending.name_id,
                (pending.session_index,),
                pending.issued_at + _seconds(self.settings.clock_skew),
            )
        return self._logged_out()

    async def _answer_logout(
        self, message: InboundMessage, idp: IdPMetadata, bindings: tuple[str, str]
    ) -> Response:
        if not self.settings.keys:
            msg = "single logout requires a key pair to sign the answer"
            raise ConfigurationError(msg)
        now = self._clock()
        request = await self._verify(
            idp,
            lambda idp: validate_logout_request(message, idp=idp, policy=self._policy, now=now),
        )
        await self._revoke_requested(idp, request)
        endpoint = idp.slo_endpoint(*bindings)
        if endpoint is None:
            return self._logged_out()
        answer = build_logout_response(
            response_id=new_id(),
            now=now,
            destination=endpoint.response_url,
            issuer=self._entity_id,
            in_response_to=request.request_id,
        )
        return self._send(
            endpoint.binding,
            endpoint.response_url,
            "SAMLResponse",
            answer,
            signed=True,
            relay_state=message.relay_state,
        )

    def _logged_out(self) -> Response:
        return RedirectResponse(self._post_logout_path, status_code=303, headers=_NO_STORE)

    def _delete_session_cookie(self, response: Response) -> None:
        response.delete_cookie(
            self._session_cookie,
            path="/",
            secure=self.settings.secure_cookies,
            httponly=True,
            samesite="lax",
        )

    # Transport

    def _send(
        self,
        binding: str,
        destination: str,
        kind: MessageField,
        message: Element,
        *,
        signed: bool,
        relay_state: str | None = None,
    ) -> Response:
        key = self.settings.keys[0] if signed else None
        if binding == BINDING_REDIRECT:
            url = redirect_url(
                destination, kind, serialize(message), relay_state=relay_state, sign_with=key
            )
            # Built by hand because RedirectResponse would re-encode the signed query string.
            return Response(status_code=303, headers={"Location": url, **_NO_STORE})
        if key is not None:
            message = sign_element(message, key, key.signature_algorithm)
        page = post_form(destination, kind, serialize(message), relay_state=relay_state)
        return HTMLResponse(page, headers={**FORM_HEADERS, **_NO_STORE})

    async def _read_form(self, request: Request) -> InboundMessage:
        return parse_form(await self._read_fields(request))

    async def _read_fields(self, request: Request) -> bytes:
        """Return the encoded fields of a form or, for GET, of the query string."""
        if request.method == "GET":
            return request.scope["query_string"]
        # Base64 adds a third, and percent-encoding a little more.
        return await self._read_body(request, _FORM_TYPE, 2 * self._policy.max_bytes)

    async def _read_body(self, request: Request, expected_type: str, limit: int) -> bytes:
        content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if content_type != expected_type:
            msg = f"unexpected content type {content_type!r}"
            raise MalformedMessageError(msg)
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > limit:
                msg = f"the request body is larger than {limit} bytes"
                raise MalformedMessageError(msg)
        return bytes(body)


def _log_failure(request: Request, exc: SAMLError) -> None:
    logger.warning("%s on %s: %s", type(exc).__name__, request.url.path, for_log(exc))


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _key(kind: str, *parts: str | list[str]) -> str:
    """Build a store key. Hashing keeps session tokens and user identifiers out of the store."""
    return f"{kind}:{_digest(json.dumps(parts))}"


def _requested_path(request: Request) -> str:
    """Return the path and query exactly as the browser sent them.

    ``request.url.path`` is decoded, which turns ``/a%2Fb`` into another page and ``/a%20b`` into
    something that is not a URL.
    """
    raw_path = request.scope.get("raw_path")
    path = quote(request.scope["path"]) if raw_path is None else raw_path.decode("latin-1")
    # Servers disagree on whether the path includes the prefix that a proxy removed.
    root = quote(request.scope.get("root_path", "").rstrip("/"))
    if path != root and not path.startswith(f"{root}/"):
        path = root + path
    query = request.scope["query_string"].decode("latin-1")
    return f"{path}?{query}" if query else path


def _epoch(value: datetime) -> int:
    """Whole seconds since 1970. Providers differ in whether they send fractions, so none count."""
    return math.floor(value.timestamp())


def _seconds(value: timedelta) -> int:
    return max(1, math.ceil(value.total_seconds()))
