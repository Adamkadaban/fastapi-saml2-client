"""Exceptions raised by this library.

Messages say exactly what was wrong and are meant for logs. The FastAPI layer never sends them to
the browser, because they can help an attacker refine a forged message.
"""

from typing import Final

_MAX_LOGGED: Final = 1000


def for_log(error: Exception) -> str:
    """Return an error's text for a log. Parts of it can come from an attacker."""
    return str(error)[:_MAX_LOGGED].encode("unicode_escape").decode()


class SAMLError(Exception):
    """Base class for every error raised by this library."""


class ConfigurationError(SAMLError):
    """The service provider is misconfigured or incompatible with the identity provider."""


class MetadataError(SAMLError):
    """Identity provider metadata could not be fetched, parsed or trusted."""


class BackChannelError(SAMLError):
    """A request to the identity provider's server failed."""


class MalformedMessageError(SAMLError):
    """A message is not well-formed XML, violates the SAML schema or exceeds a size limit."""


class SignatureError(SAMLError):
    """A signature is missing, invalid, or uses an unacceptable algorithm or structure."""


class UntrustedSignatureError(SignatureError):
    """A well-formed signature was not made by any key in the provider's metadata."""


class DecryptionError(SAMLError):
    """An encrypted element could not be decrypted with any configured key."""


class ValidationError(SAMLError):
    """A well-formed message failed a SAML processing rule, such as its audience or expiry."""


class ReplayError(ValidationError):
    """A single-use message or login attempt was presented more than once."""


class StoreError(SAMLError):
    """The store could not be reached or could not do what it was asked."""


class StoreFullError(StoreError):
    """The in-memory store reached its limit and refused to forget live entries."""


class AuthnFailedError(SAMLError):
    """The identity provider reported that it did not authenticate the user."""

    def __init__(self, status: tuple[str, ...], message: str | None = None) -> None:
        """Record the SAML status codes, outermost first, and the provider's optional message."""
        self.status = status
        self.status_message = message
        detail = f": {message}" if message else ""
        super().__init__(f"identity provider returned status {' / '.join(status)}{detail}")
