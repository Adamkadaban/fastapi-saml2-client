# Changelog

This project follows [Semantic Versioning](https://semver.org). Until 1.0, minor versions can change the API.

## 0.1.1 (2026-12-30)

Fixes from a security and quality review. Everyone has to sign in again after the update.

Security:

- A small message with a long namespace could use hundreds of megabytes of memory. It took no account, only a signature
  copied from the identity provider's public metadata.
- With several identity providers, one could take another's name by changing the entity ID in its metadata. A new entity
  ID is refused now. Set `idp_entity_id` for each of them, because this can't be noticed when the application starts.
- With several clients on one store, a logout could be forgotten too early at one of them, or caused by the provider of
  another.
- After a single logout that starts here, other sessions that came from the same one at the provider end too.
- Another site could sign a user out.
- `base_url` with `HTTPS` in capital letters turned off secure cookies.
- A slow `on_login` lengthened sessions beyond what the provider allows.
- Switching a client to another provider ends the sessions from the previous one.

Also fixed:

- Failed metadata downloads are logged, and metadata that expired during the download no longer replaces a good copy.
- A `cacheDuration` below one second counts as the shortest one.
- Prefixes such as `/campus/a` and `/campus-a` no longer share a cookie.
- Login requests for transient names leave out `AllowCreate`, and logout requests include `SPProvidedID`.
- The documentation about multi-factor authentication, several providers and stable identifiers.

## 0.1.0 (2026-12-30)

First version.
