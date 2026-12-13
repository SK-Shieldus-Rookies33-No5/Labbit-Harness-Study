"""Assembly of the lineage seams one run is built with (Iteration 51).

`lineage_bundle_for` is the single place that turns a run's `ObjectiveSpec` opt-ins into a
`protocols.LineageBundle`; `app.py` passes `bundle.projector` to the `Planner` and `bundle.ops` to
the engine. At the defaults (`ledger_projection="sliding_window"`, no requirements) the bundle
holds exactly what the Planner and the engine used before: `LINEAGE_OPS`, the production
`LineagePayloadBuilder`, `SlidingWindowProjector` and `NoopRequirementTracker`.

`bundle.requirements` is the run's tracker as declared. The planner and the engine still
rebuild their tracker from the recorded decisions every round (`run_requirement_tracker`,
`engine.runtime._requirement_check`), so a resumed run derives the same state; the bundle's
tracker is the catalog of record for callers that inspect the assembled run.
"""

from __future__ import annotations

from base_harness.core_compat_wiring import ledger_projector_for
from base_harness.engine.lineage import LINEAGE_OPS
from base_harness.planner.iterative import default_payload_builder
from base_harness.protocols import LineageBundle, LineageOps, PayloadBuilder
from base_harness.requirements import CatalogRequirementTracker, NoopRequirementTracker
from base_harness.types import ObjectiveSpec

__all__ = ["lineage_bundle_for"]


def lineage_bundle_for(
    spec: ObjectiveSpec,
    *,
    ops: LineageOps | None = None,
    payload_builder: PayloadBuilder | None = None,
) -> LineageBundle:
    """The lineage seams of a run of `spec`. A fresh projector per call: a
    `StablePrefixProjector` caches its markers for one run only."""
    return LineageBundle(
        ops=ops if ops is not None else LINEAGE_OPS,
        payload_builder=(
            payload_builder if payload_builder is not None else default_payload_builder()
        ),
        projector=ledger_projector_for(spec),
        requirements=(
            CatalogRequirementTracker(spec.requirements)
            if spec.requirements else NoopRequirementTracker()
        ),
    )
