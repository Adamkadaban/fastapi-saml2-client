"""Creates a temporary application and user in an Entra ID tenant, and removes them again.

Uses the account that the Azure CLI is signed in with, which has to be able to manage applications
and users::

    python entra.py create state.json
    python entra.py delete state.json
"""

import json
import secrets
import subprocess
import sys
import time
from pathlib import Path

import httpx

GRAPH = "https://graph.microsoft.com/v1.0"
NON_GALLERY_TEMPLATE = "8adf8e6e-67b2-4cf2-a259-e3dc5476c621"
NAME = "TEMPORARY fastapi-saml2-client test"


def azure_cli(*arguments: str) -> str:
    command = ["az", *arguments, "--output", "tsv"]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()


class Entra:
    def __init__(self) -> None:
        token = azure_cli(
            *("account", "get-access-token", "--resource", "https://graph.microsoft.com"),
            *("--query", "accessToken"),
        )
        self.http = httpx.Client(headers={"Authorization": f"Bearer {token}"}, timeout=60)

    def call(self, method: str, path: str, body: dict | None = None, *, attempts: int = 12) -> dict:
        """Call Graph, retrying because new objects take a while to be visible everywhere."""
        for attempt in range(attempts):
            response = self.http.request(method, f"{GRAPH}/{path}", json=body)
            if response.is_success:
                return response.json() if response.content else {}
            if response.status_code not in {404, 429, 503} or attempt == attempts - 1:
                break
            time.sleep(5)
        msg = f"{method} {path}: {response.status_code} {response.text}"
        raise RuntimeError(msg)

    def create(self, state_file: Path, app_url: str, profile: str = "basic") -> dict:
        created = self.call(
            "POST",
            f"applicationTemplates/{NON_GALLERY_TEMPLATE}/instantiate",
            {"displayName": NAME},
        )
        application, principal = created["application"], created["servicePrincipal"]
        tenant = azure_cli("account", "show", "--query", "tenantId")
        app_id = application["appId"]
        state = {
            "application": application["id"],
            "principal": principal["id"],
            "entity_id": f"api://{app_id}",
            "metadata_url": (
                f"https://login.microsoftonline.com/{tenant}/federationmetadata/2007-06/"
                f"federationmetadata.xml?appid={app_id}"
            ),
        }
        # Written before anything else can fail, so that delete always knows what to remove.
        state_file.touch(mode=0o600)
        state_file.write_text(json.dumps(state))

        self.call(
            "PATCH",
            f"servicePrincipals/{principal['id']}",
            {"preferredSingleSignOnMode": "saml", "appRoleAssignmentRequired": False},
        )
        self.call(
            "PATCH",
            f"applications/{application['id']}",
            {
                "identifierUris": [state["entity_id"]],
                "web": {
                    "redirectUris": [f"{app_url}/{profile}/saml/acs"],
                    "logoutUrl": f"{app_url}/{profile}/saml/slo",
                },
            },
        )
        certificate = self.call(
            "POST",
            f"servicePrincipals/{principal['id']}/addTokenSigningCertificate",
            {"displayName": "CN=fastapi-saml2-client test"},
        )
        self.call(
            "PATCH",
            f"servicePrincipals/{principal['id']}",
            {"preferredTokenSigningKeyThumbprint": certificate["thumbprint"]},
        )

        domain = next(d["id"] for d in self.call("GET", "domains")["value"] if d["isDefault"])
        name = f"saml2-test-{secrets.token_hex(4)}"
        password = f"Aa1!{secrets.token_urlsafe(24)}"
        user = self.call(
            "POST",
            "users",
            {
                "accountEnabled": True,
                "displayName": "Albert Gator",
                "givenName": "Albert",
                "surname": "Gator",
                "mailNickname": name,
                "userPrincipalName": f"{name}@{domain}",
                "passwordProfile": {
                    "forceChangePasswordNextSignIn": False,
                    "password": password,
                },
            },
        )
        state |= {"user": user["id"], "username": f"{name}@{domain}", "password": password}
        state_file.write_text(json.dumps(state))
        self.wait_for_certificate(state["metadata_url"], certificate["key"])
        return state

    def wait_for_certificate(self, metadata_url: str, certificate: str) -> None:
        """Wait until the metadata has the key that Entra signs with, which takes about a minute."""
        for _ in range(60):
            if certificate in httpx.get(metadata_url, timeout=30).text:
                return
            time.sleep(5)
        msg = "the signing certificate did not appear in the metadata"
        raise RuntimeError(msg)

    def delete(self, state_file: Path) -> None:
        """Remove everything, including the copies Entra keeps in its recycle bin for 30 days."""
        state = json.loads(state_file.read_text())
        for kind, key in (("users", "user"), ("applications", "application")):
            if identifier := state.get(key):
                self.call("DELETE", f"{kind}/{identifier}", attempts=1)
                self.call("DELETE", f"directory/deletedItems/{identifier}")
        state_file.unlink()


if __name__ == "__main__":
    action, path = sys.argv[1], Path(sys.argv[2])
    if action == "create":
        Entra().create(path, "http://localhost:18000")
    else:
        Entra().delete(path)
