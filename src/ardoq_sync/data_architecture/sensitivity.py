"""How sensitive a stated data classification is.

Collibra, ServiceNow and a tag each state a classification in their own words.
The rank here puts them in one order, so the highest of several can be chosen
and two that disagree can be told apart.
"""

import re
from typing import Tuple

# Sensitivity words, most sensitive first. A word counts only when no prefix negates
# it, so "unrestricted" and "non-confidential" are not restricted or confidential.
# Neither is a word after "not", "non" or "no" ("Not Public"), nor one joined to
# others by hyphens ("public-facing"): reading either as its level would call
# data less sensitive, or more, than anything says it is.
_NOT_A_LEVEL = re.compile(r"\b(?:not|non|no)[\s_-]+\w+|\w+(?:-\w+)+")
_SENSITIVITY_RANKS: Tuple[Tuple[int, "re.Pattern[str]"], ...] = (
    (3, re.compile(r"(?<![\w-])(?:restricted|secret|high)\b")),
    (2, re.compile(r"(?<![\w-])(?:confidential|medium)\b")),
    (1, re.compile(r"(?<![\w-])internal\b")),
    (0, re.compile(r"(?<![\w-])(?:public|low)\b")),
)


def sensitivity_rank(value: str) -> int:
    """3 restricted, secret or high; 2 confidential or medium; 1 internal; 0 public or
    low; -1 for a value that names none of them. A level that is negated, or that
    is part of a hyphenated word, is not named."""
    lowered = _NOT_A_LEVEL.sub(" ", value.lower())
    return next((rank for rank, words in _SENSITIVITY_RANKS if words.search(lowered)), -1)
