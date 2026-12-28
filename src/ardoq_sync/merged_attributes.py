"""What a component that stands for the records of several sources says of them,
as the default registries, the feature manifest and the blueprint take it
(ADR 0086).

With the feature's flag off no workspace needs the fields and the sync owns
none of them.
"""

from typing import Dict, Tuple

# The product the feature's flag switches on, as the blueprint names it.
PRODUCT_MERGED = "merged_record"

# The sources whose records the component stands for, and the source that
# supplied each value the merged record gave it.
MERGED_FROM = "merged_from"
MERGED_VALUE_SOURCES = "merged_value_sources"

# Each attribute with its field in Ardoq. All are text, the type a field has
# unless the blueprint says otherwise.
MERGED_FIELDS: Dict[str, str] = {
    MERGED_FROM: "Merged_From",
    MERGED_VALUE_SOURCES: "Merged_Value_Sources",
}
MERGED_RECORD_ATTRIBUTES: Tuple[str, ...] = tuple(MERGED_FIELDS)
