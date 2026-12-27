"""What several connectors read beside their own records, each behind a flag.

A connector that reads one of these lists the class beside or in place of
``SourceConnector``, so the base says only what every connector does:

- ``PlacementReads``: where each resource is active (ADR 0033);
- ``CapabilityReads``: the product reference library (ADR 0037);
- ``CloudEstateReads``: a cloud's exposure to the internet (ADR 0049), its
  network model (ADR 0060), the internals of its messaging services (ADR 0062),
  the connections its logs show (ADR 0080) and the client of its findings
  service (ADR 0048).

None of them is a connector: each leaves the reads of ``SourceConnector``
abstract, so discovery builds none.
"""

from typing import TYPE_CHECKING, Any, Optional, Tuple

from ardoq_sync.connectors import cloud_network
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS,
    FF_FEATURE_MESSAGING_INTERNALS,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
)

if TYPE_CHECKING:
    from ardoq_sync.architecture.product_capabilities import CapabilityLibrary


class PlacementReads(SourceConnector):
    """A connector that may read where each resource is active."""

    def placement_on(self) -> bool:
        """Whether this run reads where each resource is active (ADR 0033)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_SITE_ROTATION_ATTESTATION, default=False)
        )


class CapabilityReads(SourceConnector):
    """A connector that says what the products its resources run can do."""

    _capability_library: Optional["CapabilityLibrary"] = None

    def capability_library(self) -> "CapabilityLibrary":
        """The product reference library this connector's settings name, read once;
        empty when none is configured, so no resource says anything of capabilities
        (ADR 0037)."""
        if self._capability_library is None:
            from ardoq_sync.architecture.product_capabilities import library_of

            self._capability_library = library_of(self.settings.product_reference_path)
        return self._capability_library


class CloudEstateReads(PlacementReads):
    """A cloud's connector: its exposure, its network, its messaging and its findings."""

    # The client of the cloud's findings service, where a connector builds one
    # beside its own (ADR 0048).
    security_findings_client: Any = None
    # The network models handed out since the references they own were declared.
    _network_models: Tuple[cloud_network.Model, ...] = ()

    def exposure_on(self) -> bool:
        """Whether this run reads whether the internet reaches each resource (ADR 0049)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_NETWORK_EXPOSURE, default=False)
        )

    def network_on(self) -> bool:
        """Whether this run reads the cloud's network into the network model
        (ADR 0060)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_CLOUD_NETWORK_MODEL, default=False)
        )

    def network_model(self) -> cloud_network.Model:
        """This run's network model of one tree: off unless its flag is on, and
        sending each reference with the type the settings hold for it."""
        model = cloud_network.Model(self.network_on(), cloud_network.reference_types(self.settings))
        if model.on:
            self._network_models = (*self._network_models, model)
        return model

    def own_network_references(self) -> None:
        """Declares the network's references this source owns (ADR 0060): those
        every network model handed out since the last call stated whole, and
        none with the model off or where a tree was not finished."""
        models, self._network_models = self._network_models, ()
        whole = [model.stated_whole() for model in models]
        self._state(
            owned_reference_types=tuple(
                reference
                for reference in (whole[0] if whole else ())
                if all(reference in stated for stated in whole)
            ),
        )

    def messaging_on(self) -> bool:
        """Whether this run reads the internals of messaging services (ADR 0062)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_MESSAGING_INTERNALS, default=False)
        )

    def connections_on(self) -> bool:
        """Whether this run reads the connections the cloud's logs show (ADR 0080)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_CLOUD_OBSERVED_CONNECTIONS, default=False)
        )

    def close(self) -> None:
        """Closes the findings client, then what every connector closes."""
        try:
            if self.security_findings_client is not None:
                from ardoq_sync.security_findings.readers import close_client

                close_client(self.security_findings_client)
        finally:
            super().close()
