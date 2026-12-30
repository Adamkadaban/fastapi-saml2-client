# Configuration

All settings are arguments of `SAML2Settings`. Only `base_url` and one of `idp_metadata_url` and `idp_metadata_xml` are
required.

## Your application

| Setting | Default | |
|---|---|---|
| `base_url` | | Public address of the application, including a path if it's served below one. `http` only works for localhost. |
| `prefix` | `/saml` | Path of the SAML endpoints. |
| `entity_id` | metadata URL | Name of your application at the identity provider. |
| `keys` | none | `KeyPair` objects. The first one signs, and all RSA keys can decrypt. |
| `default_return_path` | `base_url` | Where people go after signing in if they didn't ask for a page. |
| `post_logout_path` | `base_url` | Where people go after signing out. |
| `session_lifetime` | 8 hours | Longest possible session. The identity provider can shorten it. |
| `login_lifetime` | 15 minutes | How long someone can take to sign in at the identity provider. |
| `cookie_name` | from `prefix` | Start of the cookie names. |

## The identity provider

| Setting | Default | |
|---|---|---|
| `idp_metadata_url` | | Where to fetch the metadata. |
| `idp_metadata_xml` | | The metadata itself, instead of a URL. |
| `idp_entity_id` | | Which provider to use if the metadata has several. |
| `idp_metadata_certificates` | none | Require the metadata to be signed by one of these certificates. |
| `metadata_refresh_interval` | 1 hour | How often to fetch it again. A shorter `cacheDuration` or `validUntil` wins. |
| `max_metadata_bytes` | 5 MiB | |

If fetching fails, the last copy is used until it expires. If a signature doesn't match any known key, the metadata is
fetched again right away, at most once a minute. Every failure is logged as a warning, so watch for those: without a
`validUntil`, the old keys stay trusted until fetching works again.

Redirects aren't followed, so use the final address.

If the provider's entity ID changes, the new metadata is refused until you restart the application. Set
`idp_entity_id` to the new one then, which also ends the sessions from before.

## Requests

| Setting | Default | |
|---|---|---|
| `sign_authn_requests` | if there is a key | |
| `authn_request_binding` | redirect if supported | `"redirect"` or `"post"`. |
| `response_binding` | `"post"` | `"artifact"` makes your server fetch the response. See [below](#artifacts). |
| `name_id_format` | provider's choice | Kind of identifier to ask for. |
| `authn_contexts` | none | Acceptable ways to sign in, such as multi-factor. Responses are checked too. |
| `force_authn` | `False` | Make people sign in again even if they have a session at the identity provider. |

## Responses

| Setting | Default | |
|---|---|---|
| `require_signed_assertions` | `True` | If off, a signature on the response around the assertion is enough. |
| `require_signed_responses` | `False` | |
| `require_encrypted_assertions` | `False` | Encrypted assertions are always accepted if you have an RSA key. |
| `allow_cbc_encryption` | `False` | Accept AES-CBC in addition to AES-GCM. |
| `publish_encryption_keys` | `True` | Offer your RSA keys for encryption. |
| `allow_unsolicited` | `False` | Accept logins that start at the identity provider. See [security.md](security.md). |
| `back_channel_logout` | `True` | Accept logouts straight from the provider's server. |
| `clock_skew` | 60 seconds | |
| `max_message_age` | 10 minutes | |
| `max_message_bytes` | 256 KiB | |

## Your metadata

`display_name`, `organization`, `contacts` and `requested_attributes` end up in your metadata, and federations usually
want them. `display_name` only appears together with `requested_attributes`. `sign_metadata` signs it.

## Artifacts

Normally, the browser carries the whole response from the identity provider to your application. With
`response_binding="artifact"`, it only carries a random reference, and your server fetches the response from the
provider. That keeps personal data out of the browser, and encryption isn't needed for it. Use it if your provider asks
for it, since the default is simpler and just as safe against forgery. A provider that sends the whole response anyway
still gets accepted.

Your server has to reach the provider's, and you need a key. If the provider's server uses a certificate that isn't
publicly trusted or wants a client certificate, pass your own `httpx.AsyncClient` as `http_client`.

## Back-channel logout

With a key, your metadata offers `/saml/slo/soap`, and the identity provider can use it to end a session without the
user's browser. It only works if its server can reach your application, so set `back_channel_logout=False` if it can't.

## Changing your key

1. Add the new `KeyPair` to the end of `keys`. It's published and can decrypt, but doesn't sign yet.
2. Wait until the identity provider has the new metadata.
3. Move the new one to the front.
4. Remove the old one once nothing is encrypted to it anymore.

## Post-quantum cryptography

A large quantum computer could break RSA and ECDSA. Nobody has one, but traffic that is recorded today could be
decrypted once someone does, so the connections matter first and the signatures later.

**Connections.** When your application contacts the provider, it uses ML-KEM if Python has OpenSSL 3.5 or later and the
provider supports it. Browsers do the same, so turn on `X25519MLKEM768` in the web server or proxy in front of your
application.

**Signatures.** ML-DSA works for your keys and for the provider's. None of the providers below support it for SAML yet,
and the names of the algorithms come from an
[Internet-Draft](https://datatracker.ietf.org/doc/draft-eastlake-rfc9231bis-xmlsec-uris/) that can still change, so keep
RSA until your provider asks for something else. This creates a key with OpenSSL 3.5:

```bash
openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -out saml.key
openssl req -x509 -key saml.key -days 3650 -subj "/CN=app.example.edu" -out saml.pem
```

The signatures are large, and make a redirect about 5,000 characters long. Set `authn_request_binding="post"` if a server
refuses that. Put an RSA key second in `keys` if you want encrypted assertions.

**Encryption.** Assertions can only be encrypted to RSA keys. There is a name for ML-KEM, but no agreement yet on how to
get from it to the key that encrypts the assertion. The connection already protects assertions on their way.

## Several identity providers

Create one client per provider, and give each its own `prefix` and the provider's `idp_entity_id`. Without
`idp_entity_id`, a provider can put another one's name into its metadata, and its users would look like the other one's.

```python
university = SAML2Client(
    SAML2Settings(
        base_url="https://app.example.edu",
        prefix="/university/saml",
        idp_entity_id="https://idp.university.example/idp/shibboleth",
        idp_metadata_url="https://idp.university.example/idp/shibboleth",
    ),
    store=store,
)
```

They can share a store. A session belongs to the client that created it, so to accept any of them, combine the
dependencies:

```python
async def anyone(
    student: Annotated[SAMLUser | None, Depends(university.optional_user)],
    guest: Annotated[SAMLUser | None, Depends(partner.optional_user)],
) -> SAMLUser:
    if user := student or guest:
        return user
    raise HTTPException(401)
```

Check `user.idp_entity_id` before you trust an identifier, since two providers can use the same one for different
people. The same goes for values with a scope, such as `eduPersonPrincipalName` and `eduPersonScopedAffiliation`. Nothing
stops a provider from sending `dean@university.example`, so check that the part after the `@` belongs to it.

## Attributes

`user.get("mail")` and `user.get_all("eduPersonAffiliation")` know the names that common providers use. Any other
attribute works by its exact SAML name, and `user.attributes` has all of them.

Use something stable to recognize accounts, such as `subject-id` or a persistent NameID, together with
`user.idp_entity_id`. Email addresses get reassigned, `eduPersonPrincipalName` can be too unless your federation rules it
out, and Shibboleth's default NameID is different every time.

## Notes on providers

Keycloak, Shibboleth, Entra ID, Okta and AD FS have been tested. The part about InCommon comes from its documentation.

### Keycloak

Importing the metadata as a client is enough. Leave "Sign documents" on, because Keycloak doesn't sign logout messages
without it and they get refused. It sends no attributes such as email until you add mappers for them.

Your key has to be RSA, because Keycloak 26.8 refuses everything that is signed with ECDSA.

Turn "Front channel logout" off if an administrator should be able to end sessions in your application. Keycloak only
contacts it directly then.

### Shibboleth

The default security settings work, also with artifacts. Whoever runs it has to load your metadata and release attributes to you.

### InCommon

Set `idp_metadata_url` to `https://mdq.incommon.org/entities/` followed by the URL-encoded entity ID, put the
federation's signing certificate in `idp_metadata_certificates`, and set `idp_entity_id`. The signature only says that
the metadata is from the federation, and not whose it is.

### Entra ID

Create an enterprise application, choose "Integrate any other application you don't find in the gallery", and set up
SAML with the URLs that end in `/acs` and `/slo`. Then use its values:

- `entity_id` is the identifier you entered there, such as `api://` followed by the application ID.
- `idp_metadata_url` is the "App Federation Metadata Url".

A new application can sign with a key that isn't in its metadata yet, so logins may fail for the first minute or so.
`user.email` is `None` for accounts that have no email address.

Entra ID only encrypts if you upload a certificate. It uses AES-CBC then, so you also need `allow_cbc_encryption=True`.

### Okta

Create a SAML 2.0 app integration. The "Single sign-on URL" is the one that ends in `/acs`, and the "Audience URI" is
the one that ends in `/metadata`. `idp_metadata_url` is the "Metadata URL" on the app's "Sign On" tab.

It sends no attributes until you add attribute statements. `user.email` and `user.get("displayName")` work if you name
them `email` and `displayName`.

Single logout and encryption both need your certificate, which you upload in the advanced settings. Choose AES256-GCM
for encryption, since AES-CBC is refused by default.

### AD FS

It encrypts as soon as your metadata has an encryption key, and it uses AES-CBC, so every login fails until you either
set `allow_cbc_encryption=True`, or set `publish_encryption_keys=False` and import the metadata again. The second one is
simpler if TLS is enough for you.

Your application has to use HTTPS, even for testing. AD FS also checks whether your certificate was revoked, which can't
work with a self-signed one:

```powershell
Set-AdfsRelyingPartyTrust -TargetName "your application" `
    -SigningCertificateRevocationCheck None -EncryptionCertificateRevocationCheck None
```

It sends no attributes and no NameID until you add claim rules. Single logout needs the NameID.

It doesn't support logout over SOAP, so it warns about that endpoint (MSIS7524) when you import the metadata. You can
ignore that.
