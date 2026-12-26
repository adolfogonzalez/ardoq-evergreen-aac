"""Refuses a run whose masking settings do not agree with each other (ADR 0061).

Three settings decide what a DEV or QA deployment shows: whether the sync masks
the Ardoq environment it pushes to, whether the sync masks the read model it
publishes, and whether the canonical job masks its Gold views. They are set in
different places, and nothing but this check makes them one decision:

- a deployment whose authoritative Ardoq environment is masked publishes a
  masked read model, and one that is not, does not;
- the key the views are masked with, which the warehouse reads from a secret
  scope, is the key the sync masks Ardoq with: their fingerprints are compared,
  never the keys;
- where the canonical job runs on its own, what it recorded of its masking
  (``ardoq_sync.store.masking_record``) is the same. A masked deployment that
  cannot read the record is refused too: nothing says the Gold views are masked.

A deployment that publishes to no Ardoq environment (ADR 0072) has no
environment to be masked or not: what it shows follows what it declares, the
masking settings of its read model. The first rule then reads: a deployment
whose environment masking is switched on publishes a masked read model. The
other two hold as they are.

The check runs before the sync pushes or publishes anything, and only where the
deployment publishes to Unity Catalog at all. The job checks for itself before
it refreshes a view (``ardoq_sync.canonical.masking_agreement``), against what
this check writes down of the sync's own masking first; a sync that stopped
masking writes that down once more, so that a job masked by its environment
alone finds it. A deployment that masks nothing, and never did, reads and
writes nothing here.
"""

import logging
from typing import Callable, Optional

from ardoq_sync.canonical.layout import EXECUTION_JOB
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.masking.policy import key_fingerprint, masks_primary
from ardoq_sync.masking.pseudonyms import KEY_SETTING, Pseudonymizer, checked_key
from ardoq_sync.masking.views import (
    SECRET_KEY_SETTING,
    SECRET_SCOPE_SETTING,
    UNMASKED_GROUP_SETTING,
)
from ardoq_sync.publish_target import publishing_off
from ardoq_sync.store.masking_record import TABLE_MASKING_RECORD, MaskingRecord, MaskingSetting
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation, UnityCatalogSemantics
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.feature_flags import FeatureFlags
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_CANONICAL_DATA_MODEL,
    FF_FEATURE_ENVIRONMENT_MASKING,
    FF_FEATURE_UNITY_CATALOG_PUBLISH,
)
from ardoq_sync.utils.logging import AuditLogger

_VIEW_SETTINGS = f"{SECRET_SCOPE_SETTING}, {SECRET_KEY_SETTING} and {UNMASKED_GROUP_SETTING}"


def _refused(audit: AuditLogger, reason: str, message: str) -> ConfigurationError:
    audit.log("masking.agreement.refused", reason=reason)
    return ConfigurationError(message)


def _own_setting(
    settings: EngineSettings, client: SqlWarehouseClient, audit: AuditLogger
) -> MaskingSetting:
    """What the sync masks its read model with, after checking that the key the
    warehouse reads is the one the sync masks Ardoq with."""
    views = settings.read_model_masking
    if views is None:
        return MaskingSetting(False)
    if not settings.ardoq_masking_key:
        raise _refused(audit, "no_key", f"The read model is masked and {KEY_SETTING} is not set.")
    engine = key_fingerprint(Pseudonymizer(checked_key(settings.ardoq_masking_key, KEY_SETTING)))
    warehouse = UnityCatalogSemantics(client, views).key_fingerprint(
        str(settings.unity_catalog_catalog), str(settings.unity_catalog_schema)
    )
    if warehouse != engine:
        raise _refused(
            audit,
            "key",
            f"The secret {SECRET_SCOPE_SETTING} and {SECRET_KEY_SETTING} name does not hold "
            f"the key {KEY_SETTING} holds: the views and Ardoq would show one thing under "
            "two pseudonyms. Run the bootstrap's --repair-masking-key, which writes the "
            "scope again from the key the Key Vault holds.",
        )
    return MaskingSetting(True, engine)


def check_masking_agreement(
    flags: FeatureFlags,
    settings: EngineSettings,
    warehouse: Callable[[], SqlWarehouseClient],
    formerly_masked: bool = False,
) -> Optional[MaskingSetting]:
    """Raises ConfigurationError when the deployment's masking settings disagree
    (see the module); returns the sync's own setting, or None where the
    deployment publishes nothing to Unity Catalog. ``formerly_masked`` says the
    run before left an Ardoq environment masked or renaming back."""
    log = logging.getLogger(__name__)
    audit = AuditLogger("MaskingAgreement")
    publishes = flags.is_enabled(FF_FEATURE_UNITY_CATALOG_PUBLISH, default=False) and all(
        (
            settings.databricks_host,
            settings.databricks_sql_warehouse_id,
            settings.unity_catalog_catalog,
            settings.unity_catalog_schema,
        )
    )
    if not publishes:
        return None
    views = settings.read_model_masking
    if publishing_off(settings):
        # No environment is pushed to: the masking settings of the read model
        # are what the deployment declares, and the flag must not say more.
        ardoq_masked = views is not None
        if views is None and flags.is_enabled(FF_FEATURE_ENVIRONMENT_MASKING, default=False):
            raise _refused(
                audit,
                "read_model_unmasked",
                "Environment masking is switched on for this deployment and its read model "
                f"is not masked: set {_VIEW_SETTINGS}, or its views would serve the real "
                "values.",
            )
    else:
        ardoq_masked = masks_primary(flags, list(settings.ardoq_environments))
    if ardoq_masked and views is None:
        raise _refused(
            audit,
            "read_model_unmasked",
            "The Ardoq environment this deployment pushes to is masked and its read model "
            f"is not: set {_VIEW_SETTINGS}, or its views would serve the real values.",
        )
    if views is not None and not ardoq_masked:
        raise _refused(
            audit,
            "ardoq_unmasked",
            "This deployment's read model is masked and the Ardoq environment it pushes to "
            "is not: switch environment masking on, or take the read model's masking "
            f"settings ({_VIEW_SETTINGS}) away.",
        )
    canonical = (
        flags.is_enabled(FF_FEATURE_CANONICAL_DATA_MODEL, default=False)
        and settings.canonical_execution == EXECUTION_JOB
    )
    catalog = str(settings.unity_catalog_catalog)
    written = Relation(catalog, str(settings.unity_catalog_schema), TABLE_MASKING_RECORD)
    if views is None:
        if canonical and formerly_masked:
            MaskingRecord(warehouse(), written).write(MaskingSetting(False))
        return MaskingSetting(False)
    client = warehouse()
    own = _own_setting(settings, client, audit)
    if not canonical:
        return own
    # Before the job's record is read: the job reads this one, and one of the
    # two has to be written first.
    MaskingRecord(client, written).write(own)
    relation = Relation(catalog, settings.canonical_schemas.gold, TABLE_MASKING_RECORD)
    recorded = MaskingRecord(client, relation).read()
    if recorded is None:
        raise _refused(
            audit,
            "no_record",
            "This deployment is masked and what the canonical job masks cannot be read: "
            f"run the job once, then grant the sync SELECT on {TABLE_MASKING_RECORD} in "
            "the Gold schema (apply the Terraform again).",
        )
    if recorded != own:
        raise _refused(
            audit,
            "canonical_masked" if recorded.masked != own.masked else "canonical_key",
            "The canonical job and the sync do not mask alike: the job's Gold views are "
            f"{'masked' if recorded.masked else 'not masked'} and the sync's read model is "
            f"{'masked' if own.masked else 'not masked'}"
            + (", with different keys" if recorded.masked and own.masked else "")
            + f". Give both the same {_VIEW_SETTINGS} and run the canonical job.",
        )
    log.debug("The masking settings of the sync and the canonical job agree.")
    return own
