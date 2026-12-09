"""BG-08: accepted Main to the four fixed domains, observation only."""
from __future__ import annotations
from developer.branch_governance import eligibility_core as core
from developer.branch_governance.evidence_reader import observation_cli

POLICY = core.PathPolicy("A", core.EVENT_A, core.DESTINATIONS_A,
                        tuple(core.RequiredCheck(*item) for item in core.C8),
                        "DOMAIN_HAS_UNPROMOTED_OR_DIVERGED_HISTORY")


def evaluate_main_to_domain(request: core.ObservationRequest,
                            snapshot: core.EvidenceSnapshot) -> core.ObservationReport:
    return core.make_report(request, snapshot, POLICY)


def main(argv=None) -> int:
    return observation_cli(core.EVENT_A, evaluate_main_to_domain, argv)


if __name__ == "__main__":
    raise SystemExit(main())

