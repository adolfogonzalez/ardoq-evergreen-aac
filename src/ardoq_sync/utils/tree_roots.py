"""Which root a node of a tree stands under, and what is unread under which.

A source's tree may hold several roots, an account or a subscription each, and
a read may fail under one of them alone. These are the two things that say so,
for the sync and for a feature that stamps nodes by their root.
"""

from typing import Collection, Mapping, Optional, Set

# By resource type, the ids of the root nodes under which it is unread; a type
# that is not named is unread wherever it is.
Scopes = Mapping[str, Collection[str]]


def root_of(identifier: object, parents: Mapping[str, Optional[str]]) -> Optional[str]:
    """The id of the root above ``identifier``, by each id's parent in
    ``parents``; None when the way up leaves ``parents`` or turns on itself."""
    seen: Set[str] = set()
    current = identifier
    while isinstance(current, str) and current in parents and current not in seen:
        seen.add(current)
        parent = parents[current]
        if parent is None:
            return current
        current = parent
    return None
