"""Read Microsoft Sentinel STIX 2.1 intelligence from the ThreatIntelObjects table
via the Log Analytics query API (see ADR 0003).

Only validated CVE IDs, STIX IDs and integers are interpolated into KQL.
"""

import json
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

import requests

from ardoq_sync.architecture.technology import is_cve_id
from ardoq_sync.intel.models import (
    KIND_ATTACK_PATTERN,
    KIND_CAMPAIGN,
    KIND_INTRUSION_SET,
    KIND_MALWARE,
    KIND_THREAT_ACTOR,
    KIND_VULNERABILITY,
    PROVIDER_SENTINEL,
    RELATION_TARGETS,
    RELATION_USES,
    IntelBundle,
    IntelLink,
    IntelObject,
)
from ardoq_sync.utils.azure_auth import EntraTokenCache, TokenCredential
from ardoq_sync.utils.exceptions import APIError, ValidationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import (
    PostRetry,
    create_session_with_retries,
    http_status,
    sanitize_for_log,
)

LOG_ANALYTICS_API = "https://api.loganalytics.io/v1"
LOG_ANALYTICS_SCOPE = "https://api.loganalytics.io/.default"
HTTP_TIMEOUT = 60
DEFAULT_LOOKBACK_DAYS = 90
MAX_LOOKBACK_DAYS = 3650
DEFAULT_MAX_ROWS = 500
# CVE IDs named in one query. The STIX IDs of the later queries come from a
# result, so the row limit already bounds them.
CVE_QUERY_BATCH = 500

# TLP:RED is restricted to named recipients.
DEFAULT_EXCLUDED_TLP = frozenset({"red"})
# STIX marking-definition IDs for TLP:RED: TLP 1.0 from the STIX 2.1 specification
# (section 7.2.1.4) and TLP 2.0 from the OASIS extension. Sentinel omits empty
# AdditionalFields keys, so an object can carry the marking without a TLPLevel.
TLP_RED_MARKING_IDS = (
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
)

_WORKSPACE_ID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_STIX_ID_PATTERN = re.compile(
    r"^[a-z][a-z0-9-]{0,40}--[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PEER_KINDS = {
    "threat-actor": KIND_THREAT_ACTOR,
    "intrusion-set": KIND_INTRUSION_SET,
    "campaign": KIND_CAMPAIGN,
    "malware": KIND_MALWARE,
    "attack-pattern": KIND_ATTACK_PATTERN,
}
# STIX 2.1 relationships whose target is a vulnerability.
_RELATIONSHIP_TYPES = ("targets", "exploits")


def _normalise_tlp(value: Any) -> str:
    """Normalises TLP labels such as 'TLP:RED' or 'red' to lowercase level ('red')."""
    text = str(value or "").strip().lower()
    return text[4:].strip() if text.startswith("tlp:") else text


def _latest_objects(stix_types: Iterable[str], matching: str) -> str:
    """KQL for the latest live version of each object of the kinds ``stix_types``
    names that has a version ``matching`` holds for, a predicate over the table's
    own columns.

    Only those objects are summarised: the latest version of every object of a
    kind, hundreds of thousands of relationships, was worked out to keep a few.
    The versions are found first and every version of an object that has one is
    then summarised, so a later version, one that deletes it or no longer
    matches, still decides what the object is now; the caller filters again on
    what comes back. Data may omit columns, so StixId falls back to Id. A TLP:RED
    marking ref makes the object red whatever TLPLevel says or omits.
    """
    types = _kql_list(stix_types)
    return f"""let Candidates = ThreatIntelObjects
| where StixType in ({types})
| where {matching}
| distinct Id;
ThreatIntelObjects
| where StixType in ({types})
| where Id in (Candidates)
| summarize arg_max(TimeGenerated, *) by Id
| where IsDeleted == false
| extend StixId = coalesce(tostring(Data.id), Id),
         MarkingRefs = tolower(
             strcat(tostring(Data.object_marking_refs), " ", tostring(Data.granular_markings))
         ),
         RawTlp = replace_regex(tolower(tostring(AdditionalFields.TLPLevel)), "^tlp:", "")
| extend Tlp = iff(MarkingRefs contains_cs "{TLP_RED_MARKING_IDS[0]}"
                   or MarkingRefs contains_cs "{TLP_RED_MARKING_IDS[1]}",
                   "red", RawTlp)
| extend Tlp = trim(" ", Tlp)"""


def is_stix_id(value: Any) -> bool:
    return isinstance(value, str) and bool(_STIX_ID_PATTERN.fullmatch(value))


def _kql_list(values: Iterable[str]) -> str:
    """Renders pre-validated identifiers as a KQL dynamic array of string literals."""
    return f"dynamic({json.dumps(sorted(values))})"


class SentinelClient:
    """Reads STIX 2.1 threat intelligence from a Sentinel Log Analytics workspace."""

    def __init__(
        self,
        workspace_id: str,
        credential: TokenCredential,
        session: Optional[requests.Session] = None,
        lookback_days: int = DEFAULT_LOOKBACK_DAYS,
        max_rows: int = DEFAULT_MAX_ROWS,
        excluded_tlp: Iterable[str] = DEFAULT_EXCLUDED_TLP,
    ) -> None:
        if type(workspace_id) is not str or not _WORKSPACE_ID_PATTERN.fullmatch(workspace_id):
            raise ValidationError("Sentinel workspace ID must be a Log Analytics workspace GUID.")
        if not 1 <= lookback_days <= MAX_LOOKBACK_DAYS:
            raise ValidationError(f"Lookback must be between 1 and {MAX_LOOKBACK_DAYS} days.")
        self._log = logging.getLogger(f"{__name__}.SentinelClient")
        self._audit = AuditLogger("SentinelClient")
        self.workspace_id = workspace_id
        self._tokens = EntraTokenCache(credential, LOG_ANALYTICS_SCOPE, "Log Analytics")
        # A KQL query only reads, so its POST is retried as a read is.
        self._owns_session = session is None
        self.session = session or create_session_with_retries(post_retry=PostRetry.IDEMPOTENT)
        self.lookback_days = lookback_days
        self.max_rows = max_rows
        self.excluded_tlp = frozenset(_normalise_tlp(t) for t in excluded_tlp if _normalise_tlp(t))

    def close(self) -> None:
        """Releases the connections of the session this client created; a session it
        was given is the caller's to close."""
        try:
            if self._owns_session:
                self.session.close()
        finally:
            self._tokens.close()

    def query(self, kql: str) -> List[Dict[str, Any]]:
        """Runs a KQL query and returns the primary table as a list of row dicts."""
        url = f"{LOG_ANALYTICS_API}/workspaces/{self.workspace_id}/query"
        try:
            response = self.session.post(
                url,
                json={"query": kql, "timespan": f"P{self.lookback_days}D"},
                headers={"Authorization": f"Bearer {self._tokens.bearer_token()}"},
                timeout=HTTP_TIMEOUT,
            )
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException as error:
            status = http_status(error)
            self._log.error(
                "Log Analytics query failed (status %s): %s", status, sanitize_for_log(error)
            )
            raise APIError(f"Log Analytics query failed with status {status}.") from error
        except ValueError as error:
            raise APIError("Log Analytics returned a malformed response.") from error

        if not is_json_object(payload):
            raise APIError("Log Analytics returned a malformed response.")
        if payload.get("error"):
            # Partial results would under-report; treat them as failures.
            raise APIError("Log Analytics reported a query error or partial result.")
        tables = payload.get("tables")
        if not is_json_array(tables) or not tables or not is_json_object(tables[0]):
            raise APIError("Log Analytics response has no result table.")
        table = tables[0]
        raw_columns = table.get("columns", [])
        columns = [
            str(c["name"])
            for c in raw_columns
            if is_json_object(c) and isinstance(c.get("name"), str)
        ]
        if not is_json_array(raw_columns) or len(columns) != len(raw_columns):
            raise APIError("Log Analytics result table has malformed columns.")
        rows = table.get("rows", [])
        if not is_json_array(rows):
            raise APIError("Log Analytics result table has no rows list.")
        return [
            dict(zip(columns, row, strict=True))
            for row in rows
            if is_json_array(row) and len(row) == len(columns)
        ]

    def _shareable(self, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        kept = [row for row in rows if _normalise_tlp(row.get("Tlp")) not in self.excluded_tlp]
        withheld = len(rows) - len(kept)
        if withheld:
            self._log.info("Withheld %d Sentinel object(s) by TLP marking.", withheld)
            self._audit.log("sentinel.tlp.withheld", count=withheld)
        return kept

    def _vulnerability_rows(self, cves: Sequence[str], limit: int) -> List[Dict[str, Any]]:
        names = _kql_list(cves)
        kql = f"""{_latest_objects(["vulnerability"], f"toupper(tostring(Data.name)) in ({names})")}
| extend Name = toupper(tostring(Data.name))
| where Name in ({names})
| project StixId, Name, Description = tostring(Data.description), Tlp
| take {int(limit)}"""
        return self.query(kql)

    def vulnerabilities(self, cve_ids: Iterable[str]) -> List[IntelObject]:
        """STIX vulnerability objects whose name is one of ``cve_ids``, ``max_rows``
        of them at most. The IDs are asked for ``CVE_QUERY_BATCH`` at a time: an
        estate's whole list, named twice in one query, has no bound."""
        cves = sorted(set(cve_ids))
        if not cves:
            return []
        if not all(is_cve_id(cve) for cve in cves):
            raise ValidationError("Every value must be a CVE ID.")
        rows: List[Dict[str, Any]] = []
        for start in range(0, len(cves), CVE_QUERY_BATCH):
            if len(rows) >= self.max_rows:
                break
            batch = cves[start : start + CVE_QUERY_BATCH]
            rows.extend(self._vulnerability_rows(batch, self.max_rows - len(rows)))
        results: List[IntelObject] = []
        for row in self._shareable(rows):
            stix_id, name = row.get("StixId"), row.get("Name")
            if not is_stix_id(stix_id) or not is_cve_id(name):
                self._log.warning("Skipping a Sentinel vulnerability with an invalid id or name.")
                continue
            results.append(
                IntelObject.build(
                    provider=PROVIDER_SENTINEL,
                    provider_id=str(stix_id),
                    kind=KIND_VULNERABILITY,
                    name=name,
                    description=row.get("Description"),
                    cve_id=name,
                    attributes={"tlp": row.get("Tlp")},
                )
            )
        self._log.info(
            "Sentinel returned %d vulnerability object(s) for %d CVE(s).", len(results), len(cves)
        )
        return results

    def related(self, vulnerabilities: List[IntelObject]) -> IntelBundle:
        """Actors, intrusion sets, campaigns, malware and techniques that target the given CVEs."""
        by_stix_id = {v.provider_id: v for v in vulnerabilities if is_stix_id(v.provider_id)}
        if not by_stix_id:
            return IntelBundle()

        targets = _kql_list(by_stix_id)
        relationships_kql = f"""{
            _latest_objects(["relationship"], f"tostring(Data.target_ref) in ({targets})")
        }
| extend Source = tostring(Data.source_ref), Target = tostring(Data.target_ref),
         RelationshipType = tostring(Data.relationship_type)
| where Target in ({targets})
    and RelationshipType in ({_kql_list(_RELATIONSHIP_TYPES)})
| project Source, Target, Tlp
| take {int(self.max_rows)}"""
        edges = [
            (row["Source"], row["Target"])
            for row in self._shareable(self.query(relationships_kql))
            if is_stix_id(row.get("Source")) and row.get("Target") in by_stix_id
        ]
        peer_ids: Set[str] = {source for source, _ in edges}
        if not peer_ids:
            return IntelBundle()

        peers_listed = _kql_list(peer_ids)
        peers_kql = f"""{
            _latest_objects(_PEER_KINDS, f"coalesce(tostring(Data.id), Id) in ({peers_listed})")
        }
| where StixId in ({peers_listed})
| project StixId, StixType, Name = tostring(Data.name),
          Description = tostring(Data.description), Tlp
| take {int(self.max_rows)}"""
        peers: Dict[str, IntelObject] = {}
        for row in self._shareable(self.query(peers_kql)):
            kind = _PEER_KINDS.get(str(row.get("StixType")))
            if kind is None or not is_stix_id(row.get("StixId")):
                continue
            peers[row["StixId"]] = IntelObject.build(
                provider=PROVIDER_SENTINEL,
                provider_id=row["StixId"],
                kind=kind,
                name=row.get("Name"),
                description=row.get("Description"),
                attributes={"tlp": row.get("Tlp")},
            )

        bundle = IntelBundle(objects=list(peers.values()))
        for source, target in edges:
            peer = peers.get(source)
            if peer is None:
                continue
            vulnerability = by_stix_id[target]
            if peer.kind == KIND_ATTACK_PATTERN:
                bundle.links.append(IntelLink(vulnerability.key, peer.key, RELATION_USES))
            else:
                bundle.links.append(IntelLink(peer.key, vulnerability.key, RELATION_TARGETS))
        self._log.info(
            "Sentinel linked %d related object(s) to %d vulnerability object(s).",
            len(bundle.objects),
            len(by_stix_id),
        )
        return bundle
