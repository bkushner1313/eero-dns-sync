from __future__ import annotations

from typing import ClassVar
from urllib.parse import urlparse

from requests import HTTPError

from eero_dns_sync.models import PiHoleClientDevice, PiHoleCredentialSet
from eero_dns_sync.utils import BaseURLSession


class PiHoleClient:
    """A minimal, resilient client for the Pi-hole Web API.

    Mirrors the sync-relevant surface of
    :class:`eero_dns_sync.client.adguard.AdGuardClient` (``get_clients`` /
    ``add_client_device`` / ``update_client_device`` / ``remove_client_device`` /
    ``get_groups`` / ``create_group`` / ``clear_clients``) so the sync layer can
    drive both backends the same way.

    Pi-hole addresses clients by **IP address** (AdGuard addresses them by a
    ``name`` + ``ids``), so this client is IP-centric. It also targets the
    long-stable ``/api/`` endpoints and tolerates the v5 vs. v6 response-shape
    drift (``clients``/``data`` keys, ``id`` as ``ipv4:1.2.3.4`` vs. a bare IP),
    because a given fleet may run any recent Pi-hole release.
    """

    model_fields: ClassVar[set[str]] = {"id", "ip", "name", "groups", "params"}

    def __init__(
        self,
        server_ip: str,
        auto_auth: bool = False,
        credentials: PiHoleCredentialSet | None = None,
        timeout: float = 10.0,
    ):
        if not server_ip.endswith("/"):
            server_ip += "/"
        server_url = urlparse(server_ip, "http").geturl().replace("///", "//")
        self.session = BaseURLSession(server_url, timeout=timeout)
        self.__logged_in = False
        if auto_auth:
            if not isinstance(credentials, PiHoleCredentialSet):
                raise ValueError(
                    "Parameter 'credentials' is required when 'auto_auth' is True"
                )
            self.authenticate(credentials)

    @property
    def is_authenticated(self) -> bool:
        return self.__logged_in

    def authenticate(self, credentials: PiHoleCredentialSet):
        """Store credentials on the session so every request is authenticated.

        A Web interface API token is sent as the ``Auth`` header (the modern,
        recommended path); otherwise the Web UI password rides the
        ``Authorization: password`` header -- Pi-hole's single-password scheme,
        which has no username. Either rides every request because it is set on the
        underlying ``requests.Session``.
        """
        if credentials.token:
            self.session.headers["Auth"] = credentials.token
        elif credentials.password:
            self.session.headers["Authorization"] = f"password {credentials.password}"
        self.__logged_in = True
        return credentials

    @staticmethod
    def __extract_ip(client: dict) -> str:
        """Return a client's IP from its ``ip`` field or its ``id``.

        Newer Pi-hole encodes the address in ``id`` as ``ipv4:1.2.3.4`` /
        ``ipv6:`` prefix; older builds carry a bare ``ip``. Normalise both.
        """
        ip = client.get("ip")
        if ip:
            return str(ip)
        identifier = str(client.get("id", ""))
        for prefix in ("ipv4:", "ipv6:"):
            if identifier.startswith(prefix):
                return identifier[len(prefix):]
        return identifier

    @staticmethod
    def __client_list(data) -> list[dict]:
        """Normalise the assorted ``GET /api/client`` response shapes."""
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            # v6 nests under ``data``; v5 uses ``clients``; tolerate either.
            for key in ("clients", "data"):
                value = data.get(key)
                if isinstance(value, list):
                    return value
        return []

    def add_client_device(self, device: PiHoleClientDevice) -> dict:
        """Create a Pi-hole client and enrol it in its resolved groups.

        Pi-hole enrolls a client into a group with a separate call, so creation
        and group membership are two steps. A create that fails because the
        client already exists is swallowed (like AdGuard's duplicate handling);
        the group enrolment below is idempotent, so the net effect is still
        correct.
        """
        try:
            resp = self.session.post("api/client", json={"ip": device.ip})
            resp.raise_for_status()
            result = resp.json()
        except HTTPError as e:
            errors = ("already exists", "already a known", "duplicate")
            if any(err in e.response.text.lower() for err in errors):
                result = {"name": device.name, "ip": device.ip}
            else:
                raise
        for group_id in device.groups:
            self.__add_to_group(device.ip, group_id)
        return result

    def update_client_device(
        self, device_name: str, device: PiHoleClientDevice
    ) -> dict:
        """Upsert a client and reconcile its full group membership.

        Pi-hole has no whole-client PATCH like AdGuard, so "update" means upsert
        the client by IP and then reconcile groups: add the client to any group
        in the desired set it is not yet in, and remove it from any group not in
        the desired set.
        """
        resp = self.session.post(
            "api/client",
            json={"ip": device.ip, "name": device.name or device.ip},
        )
        resp.raise_for_status()
        current = {int(g) for g in (device.params.get("groups") or [])}
        desired = {int(g) for g in device.groups}
        for group_id in desired - current:
            self.__add_to_group(device.ip, group_id)
        for group_id in current - desired:
            self.remove_from_group(group_id, device.ip)
        return {"name": device.name, "ip": device.ip}

    def remove_client_device(self, device_ip: str) -> dict:
        """Delete a Pi-hole client by its IP address."""
        resp = self.session.delete(f"api/client/{device_ip}")
        resp.raise_for_status()
        return {"ip": device_ip}

    def __add_to_group(self, ip: str, group_id: int) -> dict:
        resp = self.session.post(
            f"api/client/{ip}/group/{group_id}",
            json={"ip": ip},
        )
        resp.raise_for_status()
        return resp.json()

    def remove_from_group(self, group_id: int, ip: str) -> dict:
        resp = self.session.delete(f"api/group/{group_id}/clients/{ip}")
        resp.raise_for_status()
        return resp.json()

    def get_groups(self) -> list[dict]:
        """Return the raw Pi-hole groups (``id``/``name``/``type``...)."""
        resp = self.session.get("api/groups")
        resp.raise_for_status()
        data = resp.json()
        if isinstance(data, dict):
            for key in ("groups", "data"):
                if isinstance(data.get(key), list):
                    return data[key]
            return []
        if isinstance(data, list):
            return data
        return []

    def create_group(self, name: str, comment: str = "") -> dict:
        """Create a group and return ``{"id", "name"}`` for the new group.

        The create response shape varies across Pi-hole releases (some return the
        full group object, some ``{"created": name}``), so the authoritative id
        is resolved by re-reading the group registry by name -- the same
        approach the AdGuard client relies on for its callers.
        """
        payload = {"name": name, "type": "regular"}
        if comment:
            payload["description"] = comment
        resp = self.session.post("api/groups", json=payload)
        resp.raise_for_status()
        for group in self.get_groups():
            if group.get("name") == name:
                return {"id": int(group["id"]), "name": group["name"]}
        return {"id": None, "name": name}

    def clear_clients(self):
        for client in self.get_clients():
            self.remove_client_device(client.ip)

    def get_clients(self) -> list[PiHoleClientDevice]:
        resp = self.session.get("api/client")
        resp.raise_for_status()
        devices: list[PiHoleClientDevice] = []
        for client in self.__client_list(resp.json()):
            ip = self.__extract_ip(client)
            if not ip:
                continue
            devices.append(
                PiHoleClientDevice(
                    ip=ip,
                    name=client.get("name") or "",
                    groups=[int(g) for g in (client.get("groups") or [])],
                    params=dict(client),
                )
            )
        return devices
