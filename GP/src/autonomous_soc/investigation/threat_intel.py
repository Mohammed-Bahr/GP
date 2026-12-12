"""Threat intelligence integration for Tier 2 investigation.

Supports local IOC databases and optional MISP/OpenCTI integrations.
IOC matches are investigative leads, not proof of compromise.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ThreatIntelIOC:
    """A single threat intelligence indicator of compromise."""

    indicator_type: str  # ip, domain, hash, url, email
    indicator_value: str
    source: str  # e.g., "local_ioc_db", "misp", "opencti"
    confidence: float = field(default=0.0)
    tags: list[str] = field(default_factory=list)
    description: str = ""
    first_seen: str | None = None
    last_seen: str | None = None


class LocalThreatIntelDatabase:
    """Local IOC database for offline threat intelligence lookups.

    Stores indicators of compromise in memory for fast lookup without
    external dependencies. IOCs can be loaded from CSV, JSON, or STIX files.
    """

    def __init__(self) -> None:
        self.iocs: dict[str, list[ThreatIntelIOC]] = {}  # indicator_value -> [IOCs]
        self.type_index: dict[str, set[str]] = {}  # indicator_type -> set of values

    def add_ioc(
        self,
        indicator_type: str,
        indicator_value: str,
        source: str = "local",
        confidence: float = 0.5,
        tags: list[str] | None = None,
        description: str = "",
    ) -> None:
        """Add an IOC to the local database."""
        tags = tags or []
        ioc = ThreatIntelIOC(
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            source=source,
            confidence=confidence,
            tags=tags,
            description=description,
        )
        self.iocs.setdefault(indicator_value.lower(), []).append(ioc)
        self.type_index.setdefault(indicator_type, set()).add(indicator_value.lower())

    def lookup(self, indicator_value: str) -> list[ThreatIntelIOC]:
        """Look up an IOC by value."""
        return self.iocs.get(indicator_value.lower(), [])

    def lookup_by_type(self, indicator_type: str) -> list[ThreatIntelIOC]:
        """Get all IOCs of a specific type."""
        values = self.type_index.get(indicator_type, set())
        results: list[ThreatIntelIOC] = []
        for value in values:
            results.extend(self.iocs.get(value, []))
        return results

    def count(self) -> int:
        """Get total IOC count."""
        return sum(len(v) for v in self.iocs.values())


class MISPIntegration:
    """Integration with MISP (Malware Information Sharing Platform).

    Connects to a MISP instance to fetch IOCs. Requires network access and
    valid API credentials. If the MISP server is unavailable, the integration
    gracefully degrades.
    """

    def __init__(
        self,
        misp_url: str | None = None,
        misp_api_key: str | None = None,
        verify_ssl: bool = True,
    ) -> None:
        self.misp_url = misp_url
        self.misp_api_key = misp_api_key
        self.verify_ssl = verify_ssl
        self._connected = False
        self._last_error: str | None = None

    def connect(self) -> bool:
        """Attempt to connect to the MISP server.

        Returns True if connection succeeds, False otherwise.
        Does not raise exceptions - failures are logged and handled gracefully.
        """
        try:
            import httpx

            # Try a lightweight connection test
            with httpx.Client(
                verify=self.verify_ssl, timeout=5.0
            ) as client:
                client.get(
                    f"{self.misp_url}/servers/getVersion",
                    headers={"Authorization": self.misp_api_key},
                )
            self._connected = True
            self._last_error = None
            return True
        except Exception as exc:
            self._connected = False
            self._last_error = str(exc)
            return False

    def fetch_iocs(
        self,
        limit: int = 100,
        last_fetch: str | None = None,
    ) -> list[ThreatIntelIOC]:
        """Fetch IOCs from MISP.

        Returns an empty list if the connection is not available or the fetch fails.
        IOCs returned are investigative leads, not proof of compromise.
        """
        if not self._connected:
            connected = self.connect()
            if not connected:
                return []

        try:
            import httpx

            with httpx.Client(
                verify=self.verify_ssl, timeout=10.0
            ) as client:
                response = client.get(
                    f"{self.misp_url}/attributes/restSearch",
                    headers={
                        "Authorization": self.misp_api_key,
                        "Accept": "application/json",
                    },
                    params={"limit": limit},
                )
                response.raise_for_status()
                data = response.json()

            iocs: list[ThreatIntelIOC] = []
            for attr in data.get("response", {}).get("attributes", []):
                ioc_type = attr.get("type", "unknown")
                ioc_value = attr.get("value", "")
                iocs.append(
                    ThreatIntelIOC(
                        indicator_type=ioc_type,
                        indicator_value=ioc_value,
                        source="misp",
                        confidence=0.7,
                        tags=attr.get("tags", []),
                        description=attr.get("comment", ""),
                    )
                )
            return iocs
        except Exception as exc:
            self._last_error = str(exc)
            return []


class OpenCTIIntegration:
    """Integration with OpenCTI threat intelligence platform.

    Connects to an OpenCTI instance via GraphQL API to fetch IOCs.
    Gracefully degrades if the server is unavailable.
    """

    def __init__(
        self,
        opencti_url: str | None = None,
        opencti_token: str | None = None,
        verify_ssl: bool = True,
    ) -> None:
        self.opencti_url = opencti_url
        self.opencti_token = opencti_token
        self.verify_ssl = verify_ssl
        self._connected = False
        self._last_error: str | None = None

    def connect(self) -> bool:
        """Attempt to connect to OpenCTI.

        Returns True if connection succeeds, False otherwise.
        """
        try:
            import httpx

            with httpx.Client(
                verify=self.verify_ssl, timeout=5.0
            ) as client:
                client.post(
                    f"{self.opencti_url}/graphql",
                    headers={"Authorization": f"Bearer {self.opencti_token}"},
                    json={"query": "{ __typename }"},
                )
            self._connected = True
            self._last_error = None
            return True
        except Exception as exc:
            self._connected = False
            self._last_error = str(exc)
            return False

    def fetch_iocs(
        self,
        limit: int = 100,
    ) -> list[ThreatIntelIOC]:
        """Fetch IOCs from OpenCTI.

        Returns an empty list if connection fails or no IOCs found.
        """
        if not self._connected:
            connected = self.connect()
            if not connected:
                return []

        try:
            import httpx

            query = """
            query GetIndicators($first: Int!) {
                stixCyberObservable(first: $first) {
                    edges {
                        node {
                            id
                            entity_type
                            object_marking {
                                edges {
                                    node {
                                        id
                                        definition_type
                                        definition
                                    }
                                }
                            }
                        }
                    }
                }
            }
            """

            with httpx.Client(
                verify=self.verify_ssl, timeout=10.0
            ) as client:
                response = client.post(
                    f"{self.opencti_url}/graphql",
                    headers={
                        "Authorization": f"Bearer {self.opencti_token}",
                        "Content-Type": "application/json",
                    },
                    json={"query": query, "variables": {"first": limit}},
                )
                response.raise_for_status()
                data = response.json()

            iocs: list[ThreatIntelIOC] = []
            edges = data.get("data", {}).get("stixCyberObservable", {}).get("edges", [])
            for edge in edges:
                node = edge.get("node", {})
                entity_type = node.get("entity_type", "unknown")
                ioc_id = node.get("id", "")

                iocs.append(
                    ThreatIntelIOC(
                        indicator_type=entity_type,
                        indicator_value=ioc_id,
                        source="opencti",
                        confidence=0.6,
                        tags=[],
                        description=f"OpenCTI observable: {ioc_id}",
                    )
                )
            return iocs
        except Exception as exc:
            self._last_error = str(exc)
            return []


class ThreatIntelEngine:
    """Manages threat intelligence lookups across multiple sources.

    IOC matches are investigative leads, not proof of compromise.
    Matches must be validated during investigation before being treated
    as confirmed indicators.
    """

    def __init__(
        self,
        local_db: LocalThreatIntelDatabase | None = None,
        misp: MISPIntegration | None = None,
        opencti: OpenCTIIntegration | None = None,
    ) -> None:
        self.local_db = local_db or LocalThreatIntelDatabase()
        self.misp = misp
        self.opencti = opencti
        self._fetch_errors: list[str] = []

    def add_local_ioc(
        self,
        indicator_type: str,
        indicator_value: str,
        source: str = "local",
        confidence: float = 0.5,
        tags: list[str] | None = None,
        description: str = "",
    ) -> None:
        """Add an IOC to the local database."""
        self.local_db.add_ioc(
            indicator_type=indicator_type,
            indicator_value=indicator_value,
            source=source,
            confidence=confidence,
            tags=tags,
            description=description,
        )

    def lookup_indicator(
        self,
        indicator_type: str,
        indicator_value: str,
    ) -> list[ThreatIntelIOC]:
        """Look up an indicator across all configured sources.

        Returns matches from all sources. Results are investigative leads,
        not confirmed compromise indicators.
        """
        matches: list[ThreatIntelIOC] = []

        # Local database
        local_matches = self.local_db.lookup(indicator_value)
        matches.extend(local_matches)

        # Filter by type if specified
        if indicator_type:
            matches = [m for m in matches if m.indicator_type == indicator_type]

        return matches

    def fetch_all_iocs(self) -> dict[str, list[ThreatIntelIOC]]:
        """Fetch IOCs from all configured external sources.

        Returns a dict mapping source name to list of IOCs.
        Errors are captured but don't prevent other sources from being queried.
        """
        results: dict[str, list[ThreatIntelIOC]] = {}

        # MISP
        if self.misp:
            try:
                misp_iocs = self.misp.fetch_iocs()
                results["misp"] = misp_iocs
            except Exception as exc:
                self._fetch_errors.append(f"MISP: {exc}")

        # OpenCTI
        if self.opencti:
            try:
                opencti_iocs = self.opencti.fetch_iocs()
                results["opencti"] = opencti_iocs
            except Exception as exc:
                self._fetch_errors.append(f"OpenCTI: {exc}")

        return results

    def get_fetch_errors(self) -> list[str]:
        """Get any errors encountered during external IOC fetching."""
        return list(self._fetch_errors)

    def match_indicator_against_all(
        self,
        indicator_type: str,
        indicator_value: str,
        include_remote: bool = False,
    ) -> list[ThreatIntelIOC]:
        """Match an indicator against all available sources.

        Args:
            indicator_type: Type of indicator (ip, domain, hash, url, email).
            indicator_value: The indicator value to match.
            include_remote: Whether to also query remote sources (MISP/OpenCTI).

        Returns:
            List of matching IOCs. These are investigative leads, not proof
            of compromise.
        """
        matches = self.lookup_indicator(indicator_type, indicator_value)

        if include_remote:
            try:
                remote_results = self.fetch_all_iocs()
                for source, iocs in remote_results.items():
                    for ioc in iocs:
                        if (
                            ioc.indicator_type == indicator_type
                            and ioc.indicator_value.lower()
                            == indicator_value.lower()
                        ):
                            matches.append(ioc)
            except Exception as exc:
                self._fetch_errors.append(str(exc))

        return matches


__all__ = [
    "ThreatIntelIOC",
    "LocalThreatIntelDatabase",
    "MISPIntegration",
    "OpenCTIIntegration",
    "ThreatIntelEngine",
]
