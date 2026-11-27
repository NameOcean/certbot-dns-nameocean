"""DNS Authenticator for NameOcean DNS.

Adds the ``_acme-challenge`` TXT record through NameOcean's API v1
(``POST /api/v1/dns/{zone}/records``) and removes exactly that record afterwards
(``DELETE /api/v1/dns/{zone}/records/TXT/{id}``).
"""

import logging
import os
from typing import Any, Callable, Optional

import requests
from certbot import errors
from certbot.plugins import dns_common

logger = logging.getLogger(__name__)

API_URL = "https://nameocean.net/api/v1"
TTL = "5m"  # the shortest TTL NameOcean accepts
KEYS_URL = "https://nameocean.net/dashboard/api/"


class Authenticator(dns_common.DNSAuthenticator):
    """DNS Authenticator for NameOcean.

    Fulfills a dns-01 challenge with a TXT record in a NameOcean DNS zone.
    """

    description = (
        "Obtain certificates using a DNS TXT record (if you are using NameOcean for DNS)."
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.credentials: Optional[dns_common.CredentialsConfiguration] = None
        self._client: Optional[_NameOceanClient] = None

    @classmethod
    def add_parser_arguments(
        cls, add: Callable[..., None], default_propagation_seconds: int = 20
    ) -> None:
        super().add_parser_arguments(add, default_propagation_seconds)
        add(
            "credentials",
            help="NameOcean credentials INI file (dns_nameocean_api_key = ...). "
            "Without it the NAMEOCEAN_API_KEY environment variable is used.",
        )

    def more_info(self) -> str:
        return (
            "This plugin configures a DNS TXT record to respond to a dns-01 challenge "
            "using the NameOcean API."
        )

    def _setup_credentials(self) -> None:
        if not self.conf("credentials") and os.environ.get("NAMEOCEAN_API_KEY"):
            return
        self.credentials = self._configure_credentials(
            "credentials",
            "NameOcean credentials INI file",
            {
                "api_key": "API key with the dns:read and dns:write scopes, from " + KEYS_URL,
            },
        )

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        self._get_client().add_txt(domain, validation_name, validation)

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        self._get_client().del_txt(domain, validation_name, validation)

    def _get_client(self) -> "_NameOceanClient":
        if self._client is None:
            key = None
            if self.credentials:
                key = self.credentials.conf("api_key")
            key = key or os.environ.get("NAMEOCEAN_API_KEY")
            if not key:
                raise errors.PluginError(
                    "No NameOcean API key: pass --dns-nameocean-credentials or set NAMEOCEAN_API_KEY."
                )
            url = (self.credentials.conf("api_url") if self.credentials else None) or API_URL
            self._client = _NameOceanClient(key, url)
        return self._client


class _NameOceanClient:
    """The few NameOcean API v1 calls a dns-01 challenge needs."""

    def __init__(self, api_key: str, api_url: str = API_URL, timeout: int = 30) -> None:
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": "Bearer " + api_key,
                "Accept": "application/json",
                "User-Agent": "certbot-dns-nameocean",
            }
        )
        self._zones: Optional[list[str]] = None
        # (zone, hostname, value) -> record id, for the records this run added
        self._added: dict[tuple[str, str, str], int] = {}

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        try:
            resp = self.session.request(method, self.api_url + path, timeout=self.timeout, **kwargs)
        except requests.RequestException as e:
            raise errors.PluginError(f"NameOcean API: {method} {path}: {e}")
        if resp.status_code >= 400:
            try:
                message = resp.json().get("error") or resp.text
            except ValueError:
                message = resp.text
            raise errors.PluginError(
                f"NameOcean API: {method} {path}: HTTP {resp.status_code}: {message}"
            )
        return resp

    def _zone_for(self, domain: str) -> str:
        if self._zones is None:
            data = self._request("GET", "/dns").json()
            self._zones = [z["name"].lower().rstrip(".") for z in data.get("zones", [])]
        for guess in dns_common.base_domain_name_guesses(domain.lower().rstrip(".")):
            if guess in self._zones:
                return guess
        raise errors.PluginError(
            f"No NameOcean DNS zone for {domain} on this account "
            f"(the API key sees: {', '.join(self._zones) or 'none'})."
        )

    @staticmethod
    def _hostname(validation_name: str, zone: str) -> str:
        name = validation_name.lower().rstrip(".")
        if name == zone:
            return "@"
        return name[: -len(zone) - 1]

    def add_txt(self, domain: str, validation_name: str, validation: str) -> None:
        zone = self._zone_for(domain)
        hostname = self._hostname(validation_name, zone)
        body = {"type": "TXT", "hostname": hostname, "text": validation, "ttl": TTL}
        resp = self._request("POST", f"/dns/{zone}/records", json=body)
        self._added[(zone, hostname, validation)] = resp.json()["id"]
        logger.debug("Added TXT %s in %s (id %s)", hostname, zone, self._added[(zone, hostname, validation)])

    def del_txt(self, domain: str, validation_name: str, validation: str) -> None:
        try:
            zone = self._zone_for(domain)
            hostname = self._hostname(validation_name, zone)
            ids = []
            if (zone, hostname, validation) in self._added:
                ids.append(self._added.pop((zone, hostname, validation)))
            else:
                records = self._request("GET", f"/dns/{zone}/records").json().get("records", [])
                ids = [
                    r["id"]
                    for r in records
                    if r.get("type") == "TXT"
                    and r.get("hostname", "").lower() == hostname
                    and r.get("text") == validation
                ]
            for record_id in ids:
                try:
                    self._request("DELETE", f"/dns/{zone}/records/TXT/{record_id}")
                except errors.PluginError as e:
                    if "HTTP 404" not in str(e):
                        raise
        except errors.PluginError as e:
            logger.warning("Could not remove the TXT record for %s: %s", validation_name, e)
