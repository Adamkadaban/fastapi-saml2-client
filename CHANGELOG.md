# Changelog

This project follows [Semantic Versioning](https://semver.org). Until 1.0, minor versions can change the API.

## 0.2.0 (2026-12-30)

Post-quantum signatures with ML-DSA, for your keys and the provider's. They were tested against libxmlsec 1.3.14 in both
directions. No provider that we know of supports them for SAML yet, and the names of the algorithms can still change.

The rest are fixes from comparing this library with the known vulnerabilities and bugs of 16 others. None of the vulnerabilities
worked here, and the most important ones are tests now.

- Redirects signed with an ECDSA key work with Shibboleth, Keycloak and other Java software. Both encodings are accepted.
- Encrypted assertions, names and attributes can use namespaces that are declared outside of them.
- A signed assertion inside a signed response can do the same.
- `NameID` values are no longer trimmed, because "admin " and "admin" can be different users at the provider.
- Confirmations with a `NotBefore` in the past are accepted. The specification doesn't allow them, but some providers
  send them.
- RSA-OAEP with SHA-384 works under its standard name.
- An artifact service with a malformed international domain name no longer causes a server error.

## 0.1.1 (2026-12-30)

Fixes from a security and quality review. Everyone has to sign in again after the update.

Security:

- A small message with a long namespace could use hundreds of megabytes of memory. It took no account, only a signature
  copied from the identity provider's public metadata.
- With several identity providers, one could take another's name by changing the entity ID in its metadata. A new entity
  ID is refused now. Set `idp_entity_id` for each of them, because this can't be noticed when the application starts.
- With several clients on one store, a logout could be forgotten too early at one of them, or caused by the provider of
  another.
- After a single logout that starts here, other sessions with the same `SessionIndex` end too.
- Another site could sign a user out.
- `base_url` with `HTTPS` in capital letters turned off secure cookies.
- A slow `on_login` lengthened sessions beyond what the provider allows.
- Changing `idp_entity_id` or `idp_metadata_url` ends the sessions from the previous provider.
- Signing in again ends the session that the browser had when it started.
- With `allow_unsolicited` and several servers whose clocks differ, an assertion could be used twice.
- The provider's metadata can no longer send artifact requests to plain HTTP on the server itself, except in development.

Also fixed:

- Failed metadata downloads are logged, and metadata that expired during the download no longer replaces a good copy.
- A `cacheDuration` below one second counts as the shortest one.
- Dates in the year 9999, unreadable URLs in metadata and unusual keys no longer cause a server error.
- If Redis fails, users get a 503 response, and the SAML endpoints call `on_error`. Your own store can raise `StoreError`
  for that.
- The metadata has a `cacheDuration`, which the specification requires.
- Type checkers other than ty accept `SAML2Settings` without the optional arguments.
- Long redirect queries are refused before they are decoded, and long errors are shortened in the log.
- Prefixes such as `/campus/a` and `/campus-a` no longer share a cookie.
- Login requests for transient names leave out `AllowCreate`, and logout requests include `SPProvidedID`.
- The documentation about multi-factor authentication, several providers and stable identifiers.

## 0.1.0 (2026-12-30)

First version.
