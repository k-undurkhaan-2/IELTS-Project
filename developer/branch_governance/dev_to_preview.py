"""BG-10: exact accepted Dev to the non-authoritative Preview channel."""
from __future__ import annotations
from developer.branch_governance import eligibility_core as core
from developer.branch_governance.evidence_reader import observation_cli

# C2 is native Preview policy; all seven Actions contexts additionally remain
# part of Dev engineering acceptance. Additional live rules are unioned in core.
POLICY = core.PathPolicy("B", core.EVENT_B, core.DESTINATIONS_B,
                        tuple(core.RequiredCheck(*item) for item in core.C8),
                        "PREVIEW_NOT_ANCESTOR_OF_DEV")
CHANNEL_CLASSIFICATION = "LONG_LIVED_NON_AUTHORITATIVE_CHANNEL"


def evaluate_dev_to_preview(request: core.ObservationRequest,
                            snapshot: core.EvidenceSnapshot) -> core.ObservationReport:
    return core.make_report(request, snapshot, POLICY)


def main(argv=None) -> int:
    return observation_cli(core.EVENT_B, evaluate_dev_to_preview, argv)


if __name__ == "__main__":
    raise SystemExit(main())

