"""Creates a temporary application, policy and user in an Okta organization, and removes them again.

Needs ``OKTA_ORG_URL`` and ``OKTA_API_TOKEN``, from Security > API > Tokens::

    python okta.py create state.json
    python okta.py delete state.json
"""

import base64
import json
import os
import re
import secrets
import sys
from pathlib import Path

import httpx
from app import key_pair
from cryptography.hazmat.primitives.serialization import Encoding

NAME = "TEMPORARY fastapi-saml2-client test"
APP_URL = "http://localhost:18000"


class Okta:
    def __init__(self) -> None:
        # The address of the admin console is easy to copy by mistake.
        host = os.environ["OKTA_ORG_URL"].strip().removeprefix("https://").strip("/")
        self.url = f"https://{host.replace('-admin.okta', '.okta')}"
        token = os.environ["OKTA_API_TOKEN"].strip()
        self.http = httpx.Client(headers={"Authorization": f"SSWS {token}"}, timeout=60)

    def call(self, method: str, path: str, body: dict | None = None) -> httpx.Response:
        response = self.http.request(method, f"{self.url}/api/v1/{path}", json=body)
        if response.is_error:
            msg = f"{method} {path}: {response.status_code} {response.text}"
            raise RuntimeError(msg)
        return response

    def create(self, state_file: Path) -> None:
        state: dict[str, str] = {}

        def remember(**values: str) -> None:
            # Written after every step, so that delete always knows what to remove.
            state.update(values)
            state_file.touch(mode=0o600)
            state_file.write_text(json.dumps(state))

        # New organizations ask for two factors. This policy applies to the test application only.
        policy = self.call("POST", "policies", {"type": "ACCESS_POLICY", "name": NAME}).json()
        remember(policy=policy["id"])
        [rule] = self.call("GET", f"policies/{policy['id']}/rules").json()
        rule["actions"]["appSignOn"] = {
            "access": "ALLOW",
            "verificationMethod": {
                "type": "ASSURANCE",
                "factorMode": "1FA",
                "reauthenticateIn": "PT2H",
                "constraints": [{"knowledge": {"types": ["password"]}}],
            },
        }
        self.call("PUT", f"policies/{policy['id']}/rules/{rule['id']}", rule)

        application = self.call("POST", "apps", self.application()).json()
        remember(application=application["id"], entity_id=f"{APP_URL}/basic/saml/metadata")
        self.call("PUT", f"apps/{application['id']}/policies/{policy['id']}")
        metadata = self.call("GET", f"apps/{application['id']}/sso/saml/metadata").text
        key = re.search(r'entityID="http://www\.okta\.com/([^"]+)"', metadata)[1]
        remember(metadata_url=f"{self.url}/app/{key}/sso/saml/metadata")

        password = f"Aa1!{secrets.token_urlsafe(24)}"
        # Free organizations only allow the email domain of their owner. An alias of the owner's
        # address makes sure that Okta's notifications don't reach a stranger.
        owner = self.call("GET", "users/me").json()["profile"]["email"]
        mailbox, _, domain = owner.partition("@")
        username = f"{mailbox.partition('+')[0]}+saml2-test-{secrets.token_hex(4)}@{domain}"
        user = self.call(
            "POST",
            "users?activate=true",
            {
                "profile": {
                    "firstName": "Albert",
                    "lastName": "Gator",
                    "displayName": "Albert Gator",
                    "email": username,
                    "login": username,
                },
                "credentials": {"password": {"value": password}},
            },
        ).json()
        remember(user=user["id"], username=username, password=password)
        self.call("POST", f"apps/{application['id']}/users", {"id": user["id"]})

    def application(self) -> dict:
        saml = f"{APP_URL}/basic/saml"
        certificate = key_pair().certificate.public_bytes(Encoding.DER)
        x5c = [base64.b64encode(certificate).decode()]
        return {
            "label": NAME,
            "signOnMode": "SAML_2_0",
            "visibility": {"autoSubmitToolbar": False, "hide": {"iOS": True, "web": True}},
            "settings": {
                "signOn": {
                    "ssoAcsUrl": f"{saml}/acs",
                    "recipient": f"{saml}/acs",
                    "destination": f"{saml}/acs",
                    "audience": f"{saml}/metadata",
                    "idpIssuer": "http://www.okta.com/${org.externalKey}",
                    "subjectNameIdTemplate": "${user.userName}",
                    "subjectNameIdFormat": (
                        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
                    ),
                    "responseSigned": True,
                    "assertionSigned": True,
                    "signatureAlgorithm": "RSA_SHA256",
                    "digestAlgorithm": "SHA256",
                    "honorForceAuthn": True,
                    "authnContextClassRef": (
                        "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
                    ),
                    "slo": {
                        "enabled": True,
                        "issuer": f"{saml}/metadata",
                        "logoutUrl": f"{saml}/slo",
                    },
                    "spCertificate": {"x5c": x5c},
                    "assertionEncryption": {
                        "enabled": True,
                        "keyTransportAlgorithm": "RSA_OAEP",
                        "encryptionAlgorithm": "AES256_GCM",
                        "x5c": x5c,
                    },
                    "attributeStatements": [
                        {
                            "type": "EXPRESSION",
                            "name": name,
                            "namespace": "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified",
                            "values": [value],
                        }
                        for name, value in (
                            ("email", "user.email"),
                            ("firstName", "user.firstName"),
                            ("displayName", "user.displayName"),
                        )
                    ],
                }
            },
        }

    def delete(self, state_file: Path) -> None:
        """Remove everything. Applications and users have to be deactivated first."""
        state = json.loads(state_file.read_text())
        if application := state.get("application"):
            self.call("POST", f"apps/{application}/lifecycle/deactivate")
            self.call("DELETE", f"apps/{application}")
        if user := state.get("user"):
            self.call("DELETE", f"users/{user}")
            self.call("DELETE", f"users/{user}")
        if policy := state.get("policy"):
            self.call("DELETE", f"policies/{policy}")
        state_file.unlink()


if __name__ == "__main__":
    action, path = sys.argv[1], Path(sys.argv[2])
    getattr(Okta(), {"create": "create", "delete": "delete"}[action])(path)
