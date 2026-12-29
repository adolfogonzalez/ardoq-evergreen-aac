"""Lets one run take a share of the tests.

The CI workflow splits the suite across runners: each sets ``TEST_SHARD`` to
``<index>/<count>`` and runs the test groups that fall to it. A group is a test
class, or a module's functions outside any class, so a module whose tests are
slow is spread over the shares and does not hold one of them up. The slowest group
goes first and each goes to the share with the least to do, by the seconds in
``shard_seconds.json``. A group it does not name counts as ``OTHER_SECONDS``, so a
figure that is missing or out of date makes a share longer and never leaves a test
out: together the shares are the suite and no two overlap. Without the variable
every test runs.
"""

import json
import os
from pathlib import Path
from typing import Dict, List, Mapping, Sequence, Tuple

import pytest

SHARD_VARIABLE = "TEST_SHARD"
MAX_SHARDS = 64
SECONDS_FILE = Path(__file__).with_name("shard_seconds.json")
OTHER_SECONDS = 1.0


def shard_of(value: str) -> Tuple[int, int]:
    """The index and count in ``value``, such as ``2/4``; raises ValueError on
    anything else."""
    index_text, separator, count_text = value.strip().partition("/")
    if not separator or not index_text.isdigit() or not count_text.isdigit():
        raise ValueError(f"{SHARD_VARIABLE} must be <index>/<count>, such as 2/4")
    index, count = int(index_text), int(count_text)
    if not 1 <= index <= count <= MAX_SHARDS:
        raise ValueError(f"{SHARD_VARIABLE} must be between 1/1 and {MAX_SHARDS}/{MAX_SHARDS}")
    return index, count


def group_of(node_id: str) -> str:
    """The group a test belongs to: its module and class, or its module alone for
    a function outside a class."""
    parts = node_id.split("::")
    return "::".join(parts[:2]) if len(parts) > 2 else parts[0]


def seconds_of_groups() -> Dict[str, float]:
    """The seconds each slow group took on a CI runner."""
    seconds: Dict[str, float] = json.loads(SECONDS_FILE.read_text(encoding="utf-8"))
    return seconds


def groups_of_shard(
    groups: Sequence[str], index: int, count: int, seconds: Mapping[str, float]
) -> List[str]:
    """The groups of share ``index`` of ``count``. Every runner works out the same
    shares: ties are broken by name and by the lower share."""

    def cost(group: str) -> float:
        return seconds.get(group, OTHER_SECONDS)

    shares: List[List[str]] = [[] for _ in range(count)]
    loads = [0.0] * count
    for group in sorted(set(groups), key=lambda name: (-cost(name), name)):
        lightest = loads.index(min(loads))
        shares[lightest].append(group)
        loads[lightest] += cost(group)
    return sorted(shares[index - 1])


def pytest_collection_modifyitems(config: pytest.Config, items: List[pytest.Item]) -> None:
    value = os.environ.get(SHARD_VARIABLE, "").strip()
    if not value:
        return
    try:
        index, count = shard_of(value)
    except ValueError as e:
        raise pytest.UsageError(str(e)) from e
    groups = [group_of(item.nodeid) for item in items]
    chosen = set(groups_of_shard(groups, index, count, seconds_of_groups()))
    kept = [item for item, group in zip(items, groups, strict=True) if group in chosen]
    dropped = [item for item, group in zip(items, groups, strict=True) if group not in chosen]
    if dropped:
        config.hook.pytest_deselected(items=dropped)
        items[:] = kept
