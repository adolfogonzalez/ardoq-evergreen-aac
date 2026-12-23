"""SQL match-key extraction for canonical identity resolution (Task 2)."""

from typing import List, Sequence, Tuple

from ardoq_sync.architecture.drift import PROVIDER_ID_FIELDS
from ardoq_sync.canonical.classification import class_sql, classes_of, matchable_sql
from ardoq_sync.canonical.dog_tags import KEY_CLASSES, KEY_PREFIXES, primary_sql
from ardoq_sync.canonical.identity_tables import KEY_COLUMNS
from ardoq_sync.canonical.statements import column_list
from ardoq_sync.utils.serial_numbers import (
    MIN_SERIAL_LENGTH,
    PLACEHOLDER_SERIAL_PREFIXES,
    PLACEHOLDER_SERIALS,
)

EXACT_NATURAL_KEY = "EXACT_NATURAL_KEY"
EXACT_DOG_TAG = "EXACT_DOG_TAG"
EXACT_CPE = "EXACT_CPE"
EXACT_CLEANSED_NAME_TYPE = "EXACT_CLEANSED_NAME_TYPE"
CROSS_WORKSPACE_LINK = "CROSS_WORKSPACE_LINK"
FUZZY_NAME_REGION = "FUZZY_NAME_REGION"
FUZZY_NAME_PREFIX_LENGTH = 3

GITHUB_REPOSITORY_PREFIX = "github-repo-"
IRIUSRISK_COMPONENT_PREFIX = "iriusrisk-component-"
IRIUSRISK_PROJECT_PREFIX = "iriusrisk-project-"
ANSIBLE_HOST_TYPE = "awxhost"
DISCOVERED_PROVIDERS: Tuple[str, ...] = (*sorted(PROVIDER_ID_FIELDS), "ansible")
# The sources whose connector reads the serial number of the hardware a record is.
SERIAL_TOKENS: Tuple[str, ...] = ("servicenow", "ansible")
SERIAL_KEY_PREFIX = "serial|"

_NODE = "concat(source_system, ':', source_record_id)"


def rule_switch(rule: str) -> str:
    """The parameter that turns a rule's keys on ('on') or off ('off')."""
    return f"rule_{rule.lower()}"


def arn_tail_sql(expr: str) -> str:
    """The resource part of a lower-cased AWS ARN, matching ``utils.resource_ids.arn_tail``."""
    res = f"regexp_extract({expr}, '^[^:]*:[^:]*:[^:]*:[^:]*:[^:]*:(.*)$', 1)"
    return (
        f"CASE WHEN {res} LIKE '%/%' THEN regexp_extract({res}, '([^/]*)$', 1) "
        f"ELSE regexp_extract({res}, '([^:]*)$', 1) END"
    )


def _clean(token: str) -> str:
    return f"IDENTIFIER(:clean_{token})"


def _value(sql: str) -> str:
    return f"nullif(trim({sql}), '')"


def _json(path: str, alias: str = "") -> str:
    return f"get_json_object({alias}attributes_json, '{path}')"


def _matchable(token: str) -> str:
    condition = matchable_sql(token)
    if condition is None:
        return _clean(token)
    return f"(SELECT * FROM {_clean(token)} WHERE {condition}) matchable"  # noqa: S608


def _keys(token: str, rule: str, key: str, condition: str = "") -> str:
    return (
        f"SELECT {_NODE} AS node_id, source_system, '{rule}' AS match_rule, "  # noqa: S608
        f"{key} AS match_key, cleansed_name FROM {_matchable(token)} "
        f"WHERE :{rule_switch(rule)} = 'on'{condition}"
    )


def _discovery_keys() -> List[str]:
    uuid = _value("lower(" + _json("$.extra_fields.instance_uuid") + ")")
    fqdn = _value("lower(" + _json("$.extra_fields.fqdn") + ")")
    bindings = (
        "from_json(get_json_object(attributes_json, '$.extra_fields.runtime_bindings'), "
        "'ARRAY<STRING>')"
    )
    binding_shape = f"'^({'|'.join(DISCOVERED_PROVIDERS)})[|].+'"
    switch = rule_switch(EXACT_NATURAL_KEY)
    return [
        _keys("vmware", EXACT_NATURAL_KEY, f"concat('vmware|', {uuid})"),
        _keys(
            "ansible",
            EXACT_NATURAL_KEY,
            f"concat('ansible|', {fqdn})",
            f" AND entity_type = '{ANSIBLE_HOST_TYPE}'",
        ),
        f"SELECT node_id, source_system, '{EXACT_NATURAL_KEY}' AS match_rule, "  # noqa: S608
        "lower(trim(binding)) AS match_key, cleansed_name FROM (SELECT "
        f"{_NODE} AS node_id, source_system, cleansed_name, "
        f"explode({bindings}) AS binding FROM {_matchable('servicenow')} "
        f"WHERE :{switch} = 'on') WHERE lower(trim(binding)) RLIKE {binding_shape}",
    ]


def _serial_keys() -> List[str]:
    """A hardware serial number, lower-cased, as a key of the machine it names;
    never a placeholder (``ardoq_sync.utils.serial_numbers``)."""
    serial = "lower(trim(" + _json("$.extra_fields.serial_number") + "))"
    placeholders = ", ".join("'" + name.replace("'", "''") + "'" for name in PLACEHOLDER_SERIALS)
    made_up = "".join(
        f" AND {serial} NOT LIKE '{prefix}%'" for prefix in PLACEHOLDER_SERIAL_PREFIXES
    )
    condition = (
        f" AND length({serial}) >= {MIN_SERIAL_LENGTH} "
        f"AND {serial} NOT IN ({placeholders}){made_up}"
    )
    return [
        _keys(token, EXACT_NATURAL_KEY, f"concat('{SERIAL_KEY_PREFIX}', {serial})", condition)
        for token in SERIAL_TOKENS
    ]


def _natural_keys() -> List[str]:
    selects: List[str] = []
    for provider, id_field in sorted(PROVIDER_ID_FIELDS.items()):
        provider_id = _value("lower(" + _json(f"$.extra_fields.{id_field}") + ")")
        selects.append(_keys(provider, EXACT_NATURAL_KEY, f"concat('{provider}|', {provider_id})"))
    aws_arn = "lower(trim(" + _json("$.extra_fields.properties.Arn") + "))"
    selects.append(
        _keys(
            "aws",
            EXACT_NATURAL_KEY,
            f"concat('aws|', {_value(aws_arn)})",
            f" AND {aws_arn} LIKE 'arn:aws%'",
        )
    )
    # The tail drops the service, region and account, so two resources can share
    # it. It is a key only where one AWS record has it; the full ARN always is.
    tail = _value(arn_tail_sql(aws_arn))
    selects.append(
        "SELECT node_id, source_system, match_rule, match_key, cleansed_name FROM ("  # noqa: S608
        f"SELECT {_NODE} AS node_id, source_system, '{EXACT_NATURAL_KEY}' AS match_rule, "
        f"concat('aws|', {tail}) AS match_key, cleansed_name, "
        f"count(*) OVER (PARTITION BY {tail}) AS holders FROM {_matchable('aws')} "
        f"WHERE :{rule_switch(EXACT_NATURAL_KEY)} = 'on' AND {aws_arn} LIKE 'arn:aws%') "
        "WHERE holders = 1"
    )
    provider = "lower(trim(" + _json("$.runtime.provider") + "))"
    raw_resource_id = "lower(trim(" + _json("$.runtime.resourceId") + "))"
    resource_id = _value(raw_resource_id)
    providers = ", ".join(f"'{p}'" for p in sorted(PROVIDER_ID_FIELDS))
    selects.append(
        _keys(
            "architectureascode",
            EXACT_NATURAL_KEY,
            f"concat({provider}, '|', {resource_id})",
            f" AND {provider} IN ({providers})",
        )
    )
    # An element bound to an ARN shares the short key too, for an AWS record that
    # carries only the resource's name. Not when an AWS record holds that tail
    # under another ARN: that is a different resource of the same name.
    bound_tail = _value(arn_tail_sql(raw_resource_id))
    selects.append(
        "SELECT e.node_id, e.source_system, e.match_rule, e.match_key, e.cleansed_name "  # noqa: S608
        f"FROM (SELECT {_NODE} AS node_id, source_system, '{EXACT_NATURAL_KEY}' AS match_rule, "
        f"concat('aws|', {bound_tail}) AS match_key, cleansed_name, "
        f"{raw_resource_id} AS bound_arn, {bound_tail} AS bound_tail "
        f"FROM {_matchable('architectureascode')} "
        f"WHERE :{rule_switch(EXACT_NATURAL_KEY)} = 'on' AND {provider} = 'aws' "
        f"AND {raw_resource_id} LIKE 'arn:aws%') e "
        f"LEFT ANTI JOIN (SELECT {aws_arn} AS arn, {tail} AS arn_tail "
        f"FROM {_matchable('aws')} WHERE {aws_arn} LIKE 'arn:aws%') a "
        "ON a.arn_tail = e.bound_tail AND a.arn <> e.bound_arn"
    )
    return selects + _discovery_keys() + _serial_keys()


def _dog_tag_keys(matched_tokens: Sequence[str]) -> List[str]:
    selects: List[str] = []
    switch = rule_switch(EXACT_DOG_TAG)
    for kind, key_classes in KEY_CLASSES.items():
        for token in matched_tokens:
            wanted = sorted(classes_of(token) & set(key_classes))
            if not wanted:
                continue
            listed = ", ".join(f"'{name}'" for name in wanted)
            selects.append(
                f"SELECT {_NODE} AS node_id, source_system, '{EXACT_DOG_TAG}' AS match_rule, "  # noqa: S608
                f"concat('{KEY_PREFIXES[kind]}', {primary_sql(token, kind)}) AS match_key, "
                f"cleansed_name FROM {_clean(token)} WHERE :{switch} = 'on' "
                f"AND {class_sql(token)} IN ({listed})"
            )
    return selects


def _link_keys() -> List[str]:
    rule, switch = CROSS_WORKSPACE_LINK, rule_switch(CROSS_WORKSPACE_LINK)
    prefix_length = len(GITHUB_REPOSITORY_PREFIX)
    repositories = "from_json(get_json_object(attributes_json, '$.repositories'), 'ARRAY<STRING>')"
    models = (
        "from_json(get_json_object(attributes_json, '$.threatModelComponents'), "
        "'ARRAY<STRUCT<project: STRING, component: STRING>>')"
    )
    project_reference = _value(_json("$.extra_fields.reference_id", "p."))
    component_reference = _value(_json("$.extra_fields.reference_id", "c."))
    return [
        _keys(
            "github",
            rule,
            "concat('repository|', "
            + _value(f"lower(substr(source_record_id, {prefix_length + 1}))")
            + ")",
            f" AND source_record_id LIKE '{GITHUB_REPOSITORY_PREFIX}%'",
        ),
        f"SELECT node_id, source_system, '{rule}' AS match_rule, "  # noqa: S608
        f"concat('repository|', {_value('lower(repository)')}) AS match_key, cleansed_name "
        f"FROM (SELECT {_NODE} AS node_id, source_system, cleansed_name, "
        f"explode({repositories}) AS repository FROM {_matchable('architectureascode')} "
        f"WHERE :{switch} = 'on')",
        f"SELECT node_id, source_system, '{rule}' AS match_rule, "  # noqa: S608
        f"concat('threat_model|', {_value('model.project')}, '/', "
        f"{_value('model.component')}) AS match_key, "
        f"cleansed_name FROM (SELECT {_NODE} AS node_id, source_system, cleansed_name, "
        f"explode({models}) AS model FROM {_matchable('architectureascode')} "
        f"WHERE :{switch} = 'on')",
        "SELECT concat(c.source_system, ':', c.source_record_id) AS node_id, "  # noqa: S608
        f"c.source_system, '{rule}' AS match_rule, concat('threat_model|', "
        f"{project_reference}, '/', {component_reference}) AS match_key, "
        f"c.cleansed_name FROM {_clean('iriusrisk')} c JOIN {_clean('iriusrisk')} p "
        "ON p.source_record_id = c.parent_source_record_id "
        f"WHERE :{switch} = 'on' AND c.source_record_id LIKE '{IRIUSRISK_COMPONENT_PREFIX}%' "
        f"AND p.source_record_id LIKE '{IRIUSRISK_PROJECT_PREFIX}%'",
    ]


def build_keys_refresh(matched_tokens: Sequence[str], key_scope_nodes: str) -> str:
    """Refreshes ``entity_match_keys`` for present records and active multi-record clusters."""
    selects = _natural_keys() + _dog_tag_keys(matched_tokens) + _link_keys()
    for token in matched_tokens:
        selects.append(_keys(token, EXACT_CPE, _value("lower(" + _json("$.cpe") + ")")))
        selects.append(
            _keys(
                token,
                EXACT_CLEANSED_NAME_TYPE,
                f"concat({_value('entity_type')}, '|', {_value('cleansed_name')})",
            )
        )
        selects.append(
            _keys(
                token,
                FUZZY_NAME_REGION,
                f"concat({_value('entity_type')}, '|', {_value('region')})",
                f" AND {_value('cleansed_name')} IS NOT NULL",
            )
        )
        selects.append(
            _keys(
                token,
                FUZZY_NAME_REGION,
                f"concat('name|', {_value('entity_type')}, '|', {_value('region')}, '|', "
                f"substr({_value('cleansed_name')}, 1, {FUZZY_NAME_PREFIX_LENGTH}))",
                f" AND {_value('cleansed_name')} IS NOT NULL",
            )
        )
    return (
        f"INSERT OVERWRITE IDENTIFIER(:keys) ({column_list(KEY_COLUMNS)}) "  # noqa: S608
        f"SELECT DISTINCT {column_list(KEY_COLUMNS, 'u.')} "
        f"FROM ({' UNION ALL '.join(selects)}) u "
        f"JOIN ({key_scope_nodes}) ks ON ks.node_id = u.node_id "
        "WHERE u.match_key IS NOT NULL"
    )
