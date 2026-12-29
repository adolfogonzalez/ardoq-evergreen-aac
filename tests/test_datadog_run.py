"""Whole runs of the sync with the traces of Datadog (ADR 0089).

The offline review's own run (``_review_run``) with the two labels of Datadog on
the workloads of its cluster, read once with the switch off and once with it on
and an organisation that answers. What the traces show reaches the curated data
with its note; Ardoq, a stand-in here, is sent the same bytes.
"""

import copy
import functools
import unittest
from typing import Any, Dict, List, Mapping
from unittest.mock import patch

import _review_sources as sources
from _datadog import Datadog, Trace, organisation, reader_of
from _review_answers import Curated
from _review_run import FLAGS_ON, ReviewRun, run_review
from test_offline_review import sent, views

from ardoq_sync.canonical.data_flow_views import (
    PARTLY_REPORTED,
    UNIDENTIFIED_TARGET,
    VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
    VIEW_DATA_FLOWS_CURRENT,
)
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.datadog_connections import NOTE_NEVER_CALLING
from ardoq_sync.connectors.kubernetes import KubernetesConnector
from ardoq_sync.data_flows.rules import OBSERVED_CONNECTION
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.utils.flag_keys import FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS

SWITCHED_ON = (*FLAGS_ON, FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS)
CLUSTER = "aks-payments-prod"
DEPLOYMENTS = "/apis/apps/v1/deployments"
STATEFUL_SETS = "/apis/apps/v1/statefulsets"
PARTNER = "acquirer.example.com"
GATEWAY, API, CANARY, CACHE = (
    f"{CLUSTER}/payments/{name}"
    for name in (
        "payments-gateway (Deployment)",
        "payments-api (Deployment)",
        "payments-api-canary (Deployment)",
        "payments-cache (StatefulSet)",
    )
)
SHARED = "the service that called is stated by 2 workloads"
NEVER_CALLING = f"{SHARED}; {NOTE_NEVER_CALLING}"
CALLED_SHARED = "the service called is stated by 2 workloads"
_recorded = sources.recorded
_kubernetes = sources.kubernetes


def estate(source: str) -> Dict[str, Any]:
    """The recorded estate, with two deployments of one service and a cache."""
    held = copy.deepcopy(_recorded(source))
    if source == "kubernetes":
        deployments: List[Dict[str, Any]] = held["answers"][DEPLOYMENTS]["items"]
        canary = copy.deepcopy(deployments[0])
        canary["metadata"]["name"] = "payments-api-canary"
        deployments.append(canary)
        rows = [*deployments, *held["answers"][STATEFUL_SETS]["items"]]
        for row in rows:
            name = row["metadata"]["name"].removesuffix("-canary")
            row["metadata"]["labels"].update(
                {"tags.datadoghq.com/service": name, "tags.datadoghq.com/env": "prod"}
            )
    return held


def kubernetes(flags: Any, settings: EngineSettings) -> SourceConnector:
    connector = _kubernetes(flags, settings)
    assert isinstance(connector, KubernetesConnector)
    if flags.is_enabled(FF_FEATURE_DATADOG_OBSERVED_CONNECTIONS, default=False):
        held = Datadog(
            [
                Trace("payments-gateway", "payments-api"),
                Trace("payments-api", "payments-cache"),
                Trace("payments-api", PARTNER),
                Trace("payments-api", "blocked-ip-address"),
            ]
        )
        connector._calls = reader_of((organisation(clusters={CLUSTER: ""}), held))
    return connector


@functools.cache
def the_run(on: bool) -> ReviewRun:
    with (
        patch.object(sources, "recorded", estate),
        patch.object(sources, "kubernetes", kubernetes),
    ):
        return run_review(flags_on=SWITCHED_ON if on else FLAGS_ON)


def observed(run: ReviewRun) -> List[Mapping[str, Any]]:
    return [
        row
        for row in run.gold(VIEW_DATA_FLOWS_CURRENT)
        if row["evidence_grade"] == OBSERVED_CONNECTION
    ]


class TestTheRun(unittest.TestCase):
    def test_what_the_traces_show_reaches_the_curated_data(self) -> None:
        self.assertEqual(list(the_run(True).failed), [])
        self.assertEqual(observed(the_run(False)), [])
        curated = Curated(views(the_run(True)))
        for wanted in (
            [GATEWAY, API, "Source record", CALLED_SHARED],
            [GATEWAY, CANARY, "Source record", CALLED_SHARED],
            [API, CACHE, "Source record", NEVER_CALLING],
            [CANARY, CACHE, "Source record", NEVER_CALLING],
            [API, PARTNER, UNIDENTIFIED_TARGET, SHARED],
        ):
            with self.subTest(row=wanted):
                self.assertTrue(curated.find({"row": wanted, "in": VIEW_DATA_FLOWS_CURRENT}).held)
        rows = observed(the_run(True))
        self.assertEqual(len(rows), 8)
        for row in rows:
            self.assertEqual(row["contributing_sources"], ["Kubernetes"])
            self.assertIsNone(row["observations"])
            self.assertIsNone(row["destination_ports"])
            self.assertIsNotNone(row["observation_note"])
        # An end nobody can name is a row, and says that it is not known.
        unnamed = [
            row
            for row in rows
            if row["to_enterprise_entity_id"] is None and row["destination_name"] is None
        ]
        self.assertEqual({row["to_identified_by"] for row in unnamed}, {UNIDENTIFIED_TARGET})
        self.assertEqual(len(unnamed), 2)

    def test_the_coverage_no_longer_says_that_nobody_looked(self) -> None:
        def coverage(run: ReviewRun) -> Mapping[str, Any]:
            (row,) = [
                row
                for row in run.gold(VIEW_APPLICATION_FLOW_COVERAGE_CURRENT)
                if row["machines"] or row["observed_connections"]
            ] or [{"machines": 0}]
            return row

        self.assertEqual(coverage(the_run(False))["machines"], 0)
        row = coverage(the_run(True))
        # The cache was seen only as the one called, and nobody looked at the
        # hosts of the other sources.
        self.assertEqual((row["machines"], row["machines_reported"]), (4, 3))
        self.assertEqual(row["observation_status"], PARTLY_REPORTED)

    def test_ardoq_is_sent_the_same_bytes_with_the_switch_on_and_off(self) -> None:
        read, unread = the_run(True), the_run(False)
        self.assertTrue(any(b"payments-api-canary" in body for _, _, body in read.requests))
        self.assertEqual(sent(read), sent(unread))
        self.assertEqual(read.request_digest(), unread.request_digest())
        for _, _, body in read.requests:
            for word in (PARTNER, SHARED, "observed_connection"):
                self.assertNotIn(word.encode(), body)


if __name__ == "__main__":
    unittest.main()
