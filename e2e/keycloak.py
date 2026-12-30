"""Registers the test application in Keycloak through its admin API.

The clients are created from the metadata the application publishes, so this also checks that
Keycloak understands that metadata.
"""

import httpx

REALM = "e2e"
USERS = {
    "albert": {"email": "albert@example.edu", "firstName": "Albert", "lastName": "Gator"},
    "alberta": {"email": "alberta@example.edu", "firstName": "Alberta", "lastName": "Gator"},
}
PASSWORD = "correct horse battery staple"


class Keycloak:
    def __init__(self, url: str, admin_password: str) -> None:
        self.url = url
        self.http = httpx.Client(base_url=url, timeout=30)
        response = self.http.post(
            "/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": admin_password,
            },
        )
        response.raise_for_status()
        self.http.headers["Authorization"] = f"Bearer {response.json()['access_token']}"

    def call(self, method: str, path: str, **options) -> httpx.Response:
        response = self.http.request(method, f"/admin/realms{path}", **options)
        if response.is_error:
            msg = f"{method} {path}: {response.status_code} {response.text}"
            raise RuntimeError(msg)
        return response

    def reset(self) -> None:
        if self.http.get(f"/admin/realms/{REALM}").is_success:
            self.call("DELETE", f"/{REALM}")
        self.call("POST", "", json={"realm": REALM, "enabled": True})
        for name, details in USERS.items():
            self.call(
                "POST",
                f"/{REALM}/users",
                json={
                    "username": name,
                    "enabled": True,
                    "emailVerified": True,
                    "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}],
                    **details,
                },
            )

    def register(self, metadata: bytes, mail_oid: str, *, front_channel: bool) -> None:
        client = self.call(
            "POST",
            f"/{REALM}/client-description-converter",
            content=metadata,
            headers={"content-type": "application/xml"},
        ).json()
        client["frontchannelLogout"] = front_channel
        client["protocolMappers"] = [
            {
                "name": name,
                "protocol": "saml",
                "protocolMapper": "saml-user-property-mapper",
                "config": {
                    "user.attribute": source,
                    "attribute.name": oid,
                    "friendly.name": name,
                    "attribute.nameformat": "URI Reference",
                },
            }
            for name, source, oid in (
                ("mail", "email", mail_oid),
                ("givenName", "firstName", "urn:oid:2.5.4.42"),
            )
        ]
        self.call("POST", f"/{REALM}/clients", json=client)

    def end_sessions(self, username: str) -> None:
        users = self.call("GET", f"/{REALM}/users", params={"username": username, "exact": "true"})
        self.call("POST", f"/{REALM}/users/{users.json()[0]['id']}/logout")
