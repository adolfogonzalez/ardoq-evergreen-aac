"""Read-only Google Threat Intelligence client (VirusTotal v3 API, X-Apikey header).

Fetches vulnerability collections for a technology or CVE, and related actors,
campaigns, malware and ATT&CK techniques for exploited vulnerabilities. Never
requests raw indicators.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests

from ardoq_sync.architecture.technology import (
    Technology,
    cpe_strings,
    is_cve_id,
    is_safe_technology_name,
)
from ardoq_sync.intel.models import (
    KIND_ATTACK_PATTERN,
    KIND_CAMPAIGN,
    KIND_MALWARE,
    KIND_THREAT_ACTOR,
    KIND_VULNERABILITY,
    PROVIDER_GTI,
    RELATION_TARGETS,
    RELATION_USES,
    IntelBundle,
    IntelLink,
    IntelObject,
)
from ardoq_sync.utils.exceptions import APIError, ValidationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import (
    create_session_with_retries,
    http_status,
    sanitize_for_log,
    validate_id,
)

GTI_API_BASE_URL = "https://www.virustotal.com/api/v3"
HTTP_TIMEOUT = 30
DEFAULT_MAX_RESULTS = 5
DEFAULT_REQUEST_BUDGET = 300

# GTI exploitation states, least to most severe; any other state ranks below them.
EXPLOITATION_SEVERITY: Tuple[str, ...] = ("Reported", "Suspected", "Confirmed", "Wide")
# exploitation_state values meaning exploitation is reported or confirmed.
EXPLOITED_STATES = frozenset(EXPLOITATION_SEVERITY)


def exploitation_rank(state: object) -> int:
    """0 for a state that is not one of EXPLOITATION_SEVERITY, else its position from 1."""
    return EXPLOITATION_SEVERITY.index(state) + 1 if state in EXPLOITATION_SEVERITY else 0


_COLLECTION_KIND = {
    "vulnerability": KIND_VULNERABILITY,
    "threat-actor": KIND_THREAT_ACTOR,
    "campaign": KIND_CAMPAIGN,
    "malware-family": KIND_MALWARE,
}
# Relationship name, kind of the related objects, and the edge direction.
_RELATED = (
    ("threat_actors", KIND_THREAT_ACTOR, RELATION_TARGETS),
    ("campaigns", KIND_CAMPAIGN, RELATION_TARGETS),
    ("malware_families", KIND_MALWARE, RELATION_TARGETS),
    ("attack_techniques", KIND_ATTACK_PATTERN, RELATION_USES),
)
_VULNERABILITY_ATTRIBUTES = (
    "exploitation_state",
    "risk_rating",
    "exploit_availability",
    "predicted_risk_rating",
)


class RequestBudgetExhausted(APIError):
    """Raised when a run has used its GTI request allowance. ``partial`` holds what a
    lookup had already read when it ran out."""

    def __init__(self, message: str, partial: Optional[IntelBundle] = None) -> None:
        super().__init__(message)
        self.partial = partial if partial is not None else IntelBundle()


class GTIClient:
    """Read-only GTI client with a per-run request budget."""

    def __init__(
        self,
        api_key: str,
        session: Optional[requests.Session] = None,
        max_results: int = DEFAULT_MAX_RESULTS,
        request_budget: int = DEFAULT_REQUEST_BUDGET,
    ) -> None:
        if not api_key:
            raise ValidationError("GTI API key is empty.")
        self._log = logging.getLogger(f"{__name__}.GTIClient")
        self._audit = AuditLogger("GTIClient")
        self._owns_session = session is None
        self.session = session or create_session_with_retries()
        self.session.headers.update({"X-Apikey": api_key, "Accept": "application/json"})
        self.max_results = max_results
        self._remaining = request_budget
        self._related_cache: Dict[str, IntelBundle] = {}
        # One search per query and run: many components declare the same CVE or
        # technology, and each search spends the request budget.
        self._search_cache: Dict[str, List[IntelObject]] = {}

    def close(self) -> None:
        """Releases the connections of the session this client created; a session it
        was given is the caller's to close."""
        if self._owns_session:
            self.session.close()

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        if self._remaining <= 0:
            raise RequestBudgetExhausted("GTI request budget for this run is exhausted.")
        self._remaining -= 1
        try:
            response = self.session.get(
                f"{GTI_API_BASE_URL}{path}", params=params, timeout=HTTP_TIMEOUT
            )
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException as error:
            status = http_status(error)
            self._log.error("GTI request failed (status %s): %s", status, sanitize_for_log(error))
            raise APIError(f"GTI request failed with status {status}.") from error
        except ValueError as error:
            raise APIError("GTI returned a malformed response.") from error

        data = payload.get("data") if is_json_object(payload) else None
        if not is_json_array(data):
            raise APIError("GTI response has no data list.")
        return [item for item in data if self._well_formed(item)]

    def _well_formed(self, item: Any) -> bool:
        if (
            is_json_object(item)
            and isinstance(item.get("id"), str)
            and item["id"]
            and isinstance(item.get("attributes"), dict)
        ):
            return True
        self._log.warning("Skipping a malformed GTI object.")
        return False

    def _search(self, query: str) -> List[IntelObject]:
        cached = self._search_cache.get(query)
        if cached is not None:
            return list(cached)
        items = self._get(
            "/collections",
            params={
                "filter": f"collection_type:vulnerability {query}",
                "order": "relevance-",
                "limit": self.max_results,
            },
        )
        found = [self._vulnerability(item) for item in items]
        self._search_cache[query] = found
        return list(found)

    @staticmethod
    def _vulnerability(item: Dict[str, Any]) -> IntelObject:
        attributes = item["attributes"]
        cve_id = attributes.get("cve_id")
        return IntelObject.build(
            provider=PROVIDER_GTI,
            provider_id=item["id"],
            kind=KIND_VULNERABILITY,
            name=attributes.get("name") or cve_id,
            description=attributes.get("executive_summary") or attributes.get("description"),
            cve_id=cve_id if is_cve_id(cve_id) else None,
            cpes=cpe_strings(attributes.get("cpes") or []),
            attributes={key: attributes.get(key) for key in _VULNERABILITY_ATTRIBUTES},
        )

    def search_vulnerabilities(self, technology: Technology) -> List[IntelObject]:
        """Vulnerability collections GTI associates with a technology name."""
        # Embedded in the search filter.
        if not is_safe_technology_name(technology.name):
            raise ValidationError("Technology name is not safe to use in a GTI filter.")
        # Quoted as one phrase: a bare name with spaces, "OR" or "-" would change the
        # filter's terms. The name allows no double quote.
        results = self._search(f'"{technology.name}"')
        self._log.info(
            "GTI returned %d vulnerability collection(s) for technology '%s'.",
            len(results),
            sanitize_for_log(technology.name, 100),
        )
        return results

    def lookup_cve(self, cve_id: str) -> Optional[IntelObject]:
        """The GTI vulnerability collection whose cve_id is exactly ``cve_id``."""
        if not is_cve_id(cve_id):
            raise ValidationError("Not a CVE ID.")
        return next((v for v in self._search(cve_id) if v.cve_id == cve_id), None)

    @staticmethod
    def is_exploited(vulnerability: IntelObject) -> bool:
        return vulnerability.attribute("exploitation_state") in EXPLOITED_STATES

    def related(self, vulnerability: IntelObject) -> IntelBundle:
        """Actors, campaigns, malware and ATT&CK techniques tied to an exploited vulnerability."""
        cached = self._related_cache.get(vulnerability.provider_id)
        if cached is not None:
            return cached

        collection_id = validate_id(vulnerability.provider_id, "GTI collection ID")
        bundle = IntelBundle()
        for relationship, kind, relation in _RELATED:
            try:
                items = self._get(
                    f"/collections/{quote(collection_id, safe='')}/{relationship}",
                    params={"limit": self.max_results},
                )
            except RequestBudgetExhausted as error:
                # Not cached: a later run reads the whole set.
                raise RequestBudgetExhausted(str(error), partial=bundle) from error
            for item in items:
                attributes = item["attributes"]
                related = IntelObject.build(
                    provider=PROVIDER_GTI,
                    provider_id=item["id"],
                    kind=kind,
                    name=attributes.get("name"),
                    description=attributes.get("description"),
                )
                bundle.objects.append(related)
                if relation == RELATION_USES:
                    bundle.links.append(IntelLink(vulnerability.key, related.key, relation))
                else:
                    bundle.links.append(IntelLink(related.key, vulnerability.key, relation))

        self._related_cache[vulnerability.provider_id] = bundle
        return bundle

    def threat_profile_recommendations(self, profile_id: str) -> List[IntelObject]:
        """Threats GTI recommends for the organisation's configured threat profile."""
        safe_id = validate_id(profile_id, "GTI threat profile ID")
        items = self._get(
            f"/threat_profiles/{quote(safe_id, safe='')}/recommendations",
            params={"limit": self.max_results},
        )
        recommendations: List[IntelObject] = []
        for item in items:
            attributes = item["attributes"]
            kind = _COLLECTION_KIND.get(str(attributes.get("collection_type")))
            if kind is None:
                continue
            recommendations.append(
                self._vulnerability(item)
                if kind == KIND_VULNERABILITY
                else IntelObject.build(
                    provider=PROVIDER_GTI,
                    provider_id=item["id"],
                    kind=kind,
                    name=attributes.get("name"),
                    description=attributes.get("description"),
                )
            )
        self._audit.log(
            "gti.threat_profile.read", profile=safe_id, recommendations=len(recommendations)
        )
        return recommendations
