"""Lets one run take a share of the test modules.

The CI workflow splits the suite across runners: each sets ``TEST_SHARD`` to
``<index>/<count>`` and runs the modules that fall to it. The shares are whole
modules, taken in turn from the sorted list, so together they are the suite and
no two overlap. Without the variable every test runs.
"""

import os
from typing import List, Sequence, Tuple

import pytest

SHARD_VARIABLE = "TEST_SHARD"
MAX_SHARDS = 64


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


def modules_of_shard(modules: Sequence[str], index: int, count: int) -> List[str]:
    """The modules of share ``index`` of ``count``: every ``count``-th of the sorted
    list, starting at the ``index``-th."""
    return sorted(set(modules))[index - 1 :: count]


def pytest_collection_modifyitems(config: pytest.Config, items: List[pytest.Item]) -> None:
    value = os.environ.get(SHARD_VARIABLE, "").strip()
    if not value:
        return
    try:
        index, count = shard_of(value)
    except ValueError as e:
        raise pytest.UsageError(str(e)) from e
    module_of = [item.nodeid.split("::", 1)[0] for item in items]
    chosen = set(modules_of_shard(module_of, index, count))
    kept = [item for item, module in zip(items, module_of, strict=True) if module in chosen]
    dropped = [item for item, module in zip(items, module_of, strict=True) if module not in chosen]
    if dropped:
        config.hook.pytest_deselected(items=dropped)
        items[:] = kept
