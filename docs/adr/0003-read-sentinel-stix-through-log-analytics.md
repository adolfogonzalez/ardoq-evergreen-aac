# 0003. Read Sentinel STIX intelligence through Log Analytics

- **Status:** Accepted
- **Date:** 2026-10-05

## Context

The organisation already receives STIX/TAXII feeds in Microsoft Sentinel. The
Sentinel "Threat Intelligence - TAXII" data connector is a TAXII client: it
imports feeds but does not serve them back over TAXII. Sentinel stores imported
objects as STIX 2.1 in the `ThreatIntelObjects` Log Analytics table, with the
object type in `StixType`, the object in `Data`, an `IsDeleted` flag and the TLP
marking in `AdditionalFields.TLPLevel`.

## Decision

Read the table through the Log Analytics query API
(`POST https://api.loganalytics.io/v1/workspaces/{id}/query`, token scope
`https://api.loganalytics.io/.default`) using the existing Azure credential
chain. Use the latest version of each object, ignore deleted objects, and
withhold TLP:RED objects. Only validated CVE IDs, STIX IDs and integers are
interpolated into KQL.

## Consequences

- No second TAXII integration to operate; the feeds Sentinel already curates
  are the feeds Ardoq sees.
- The service identity needs Log Analytics Reader (or narrower) on the
  Sentinel workspace.
- Objects whose latest version is older than `SENTINEL_LOOKBACK_DAYS` are not
  seen; the default is 90 days.
- Partial query results are treated as failures, so intel is never silently
  under-reported.

## Notes

- **2026-11-01.** `TLPLevel` alone was not enough: Sentinel omits empty
  `AdditionalFields` keys, so an object marked TLP:RED only through
  `Data.object_marking_refs` was shared. An object is now also treated as
  TLP:RED when its marking references hold the TLP 1.0
  (`marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed`, STIX 2.1 section
  7.2.1.4) or TLP 2.0 (`marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1`,
  OASIS TLP 2.0 extension) definition. The decision is unchanged.
