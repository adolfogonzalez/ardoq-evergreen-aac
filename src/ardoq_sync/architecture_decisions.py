"""The words of an architecture decision (ADR 0084): what the ServiceNow source
and the decision files of a design say of one, and what the Gold views read.

A decision of ServiceNow is a record of that source's tree. A decision of a
design is staged beside the architecture source's tree, as a finding is (ADR
0079), and is never part of it, so nothing of it is sent to Ardoq. Neither says
what the decision says: a title, where it stands, what it is about and where to
open it.

Kept in one module so the words a source writes and the words a view reads are
the same words. It imports the standard library alone: the bootstrap reads the
registries, which name these words, without the package's dependencies.
"""

from typing import Dict, Mapping

# The feature as a deployment switches its Ardoq type and fields on.
PRODUCT_DECISIONS = "decisions"

# The relationship from a decision to what it is about.
GOVERNS = "GOVERNS"

# The reference that carries it in Ardoq: its name, the key the blueprint knows
# it by and the setting that holds its type.
GOVERNS_REFERENCE_NAME = "Governs"
GOVERNS_REFERENCE_KEY = "servicenowDecisionLink"
GOVERNS_REFERENCE_SETTING = "servicenow_decision_reference_type"

NOT_REPORTED = "Not reported"
APPROVED = "Approved"
# The states of a version in ServiceNow, as they are shown.
VERSION_STATES: Mapping[str, str] = {
    "draft": "Draft",
    "submitted": "Submitted",
    "in_process": "In process",
    "approved": APPROVED,
    "approved_not_current": "Approved, not current",
    "rejected": "Rejected",
}

STATE_FIELD = "decision_state"
VERSION_FIELD = "decision_version"
NEWER_VERSION_FIELD = "decision_newer_version"
NEWER_STATE_FIELD = "decision_newer_state"
DOCUMENT_STATE_FIELD = "decision_document_state"
CATEGORY_FIELD = "decision_category"
ADDRESS_FIELD = "decision_address"
# On a decision whose standing the run could not tell, since versions were held
# back: no field of the component, and what Ardoq says of it stays.
STANDING_UNREAD_FIELD = "decision_standing_unread"
STANDING_FIELDS = (STATE_FIELD, VERSION_FIELD, NEWER_VERSION_FIELD, NEWER_STATE_FIELD)
CHANGED_AT_FIELD = "decision_changed_at"
TARGETS_NOT_FOUND_FIELD = "decision_targets_not_found"
TARGETS_NOT_FOUND_LIST_FIELD = "decision_targets_not_found_list"
# How many of the things that were not found a decision names; it counts them all.
MAX_NOT_FOUND = 20
NUMBER_FIELD = "decision_number"
FILE_FIELD = "decision_file"

# The fields a workspace needs, each with its field in Ardoq.
DECISION_ATTRIBUTE_FIELDS: Dict[str, str] = {
    STATE_FIELD: "Decision_State",
    VERSION_FIELD: "Decision_Version",
    NEWER_VERSION_FIELD: "Decision_Newer_Version",
    NEWER_STATE_FIELD: "Decision_Newer_State",
    DOCUMENT_STATE_FIELD: "Decision_Document_State",
    CATEGORY_FIELD: "Decision_Category",
    ADDRESS_FIELD: "Decision_Address",
}

# What an application of the ServiceNow source says of the read, while the
# feature is on: a record without it is one nobody asked about.
READ_FIELD = "architecture_decisions_read"
READ_REASON_FIELD = "architecture_decisions_reason"
READ = "Read"
NOT_READ = "Not read"

# A decision of a design, as the architecture source's batch holds it.
DESIGN_SOURCE = "ArchitectureAsCode"
DESIGN_DECISION_TYPE = "Architecture Decision Record"
RECORD_ID_PREFIX = "architecture-as-code-"
# No element's ID starts with an underscore, so none can be taken for one.
DESIGN_DECISION_ID_PREFIX = f"{RECORD_ID_PREFIX}_decision-"
