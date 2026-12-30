# Security

## What the library does

- Only data that was covered by a valid signature is used. After a check, everything is read from the bytes that were
  signed and never from the original document, which is what stops signature wrapping.
- Only keys from the identity provider's metadata count. Certificates inside a message are ignored.
- A response has to answer a login that the same browser started, and works once.
- Audience, recipient, issuer and all time limits are always checked.
- DTDs, entities, comments and processing instructions in messages are refused, and sizes are limited before and after
  decompression.
- Redirects after signing in only go to paths on your own site.
- Session tokens are random, change with every login, and are only stored as hashes.
- When the identity provider ends a session, it stays ended even if a login for it is still on its way.
- Users see a generic error. The reason goes to the `fastapi_saml2_client` logger.

## What is left to you

- Serve the application over HTTPS and keep `base_url` correct.
- Limit how often one address can call `/saml/login`. Every call stores a small entry for up to 15 minutes, and nobody
  can start a login while a `MemoryStore` has 100,000 of them. If you
  combine artifacts with `allow_unsolicited`, limit `/saml/acs` too, because each call makes your server contact the
  identity provider.
- Set `maxmemory-policy noeviction` in Redis. If it drops entries early, used assertions could be used again and sessions
  that were logged out could come back.
- Decide who gets in. Anyone the identity provider lets sign in gets a session unless `on_login` refuses, and can open
  every page that doesn't use `require_attribute` or a check of your own.
- Set `idp_entity_id` for every client if you have [several providers](configuration.md#several-identity-providers).
- Protect your own forms against CSRF. The session cookie is `SameSite=Lax`, which covers most of it.
- Set `idp_metadata_certificates` if the metadata comes from a federation, and use metadata that has a `validUntil`. An
  old signed copy is accepted forever without one.
- Don't show users the text or type of an exception in `on_error`.

## Settings that weaken it

`allow_unsolicited` accepts logins that didn't start at your application, so they can't be tied to a browser. An attacker
can use that to sign someone in to the attacker's account and wait for them to enter something private. If people should
be able to start from a portal, link to `/saml/login` from there.

`allow_cbc_encryption` accepts encryption that can't detect changes. Signatures are still required, but an attacker who
captured an encrypted assertion could try to learn its contents from how the application responds.

`require_signed_assertions=False` is fine if responses are signed. A message where neither is signed is always refused.

## What SAML itself can't prevent

Someone who steals a response to a login they started themselves, before it reaches your application, can use it. That's
why the response only travels over TLS and only to the address in your metadata. With artifacts, it doesn't have to pass
through the browser at all.

With artifacts, your server also connects to the address in the provider's metadata, which can be one inside your
network. Restrict outgoing connections if you don't trust the provider with that.

## Reporting a problem

See [SECURITY.md](../SECURITY.md).
