"""BG-08 A01-A08 synthetic tests of the fixed Main-to-domain production path."""
from __future__ import annotations
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock
ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from developer.branch_governance import eligibility_core as c
from developer.branch_governance import evidence_reader as e
from developer.branch_governance import main_to_domain as a
from developer.tests.ci.test_bg_eligibility_core import (
    BEFORE, CANDIDATE, TREE, NOW, ObservationAssertions, fixture, reader, synthetic_cli, bootstrap_fixture, collect_bootstrap, NativeAuthorities,
)


class MainToDomainTest(ObservationAssertions, unittest.TestCase):
    def test_A01_eligible_four_ordered_destinations(self):
        request, snapshot = fixture()
        report = a.evaluate_main_to_domain(request, snapshot)
        self.assertEqual(report.primary_result, c.Result.ELIGIBLE)
        self.assertEqual(tuple(row.destination for row in report.destinations),
                         tuple("refs/heads/" + name for name in c.DESTINATIONS_A))
        for row in report.destinations:
            self.assertEqual((row.before_oid, row.planned_after_oid, row.observed_after_oid),
                             (BEFORE, CANDIDATE, BEFORE))
            self.assertEqual(row.technical_result, c.Result.ELIGIBLE)
            self.assertEqual(row.topology.state, c.Predicate.PASS)
            self.assertEqual(row.execution_admission, c.Admission.NOT_REQUESTED)
        self.assertEqual(c.serialize_report(report), c.serialize_report(a.evaluate_main_to_domain(request, snapshot)))
        self.assert_observation(report)

    def test_A01_exact_cli_seals_eligible_and_replays(self):
        status, report = synthetic_cli(self, a, c.EVENT_A)
        self.assertEqual(status, 0)
        self.assertEqual(report["primary_result"], "ELIGIBLE")
        self.assertEqual(len(report["destinations"]), 4)

    def test_A02_each_and_all_no_op_variants(self):
        for selected in tuple((name,) for name in c.DESTINATIONS_A) + (c.DESTINATIONS_A,):
            request, snapshot = fixture(no_op=selected)
            report = a.evaluate_main_to_domain(request, snapshot)
            for row, name in zip(report.destinations, c.DESTINATIONS_A):
                self.assertEqual(row.primary_result, c.Result.NO_OP if name in selected else c.Result.ELIGIBLE)
                if name in selected:
                    self.assertEqual(row.before_oid, row.planned_after_oid)
                    self.assertEqual(row.execution_admission, c.Admission.NO_OP)
                    self.assertEqual(row.operation_authorization, c.Authorization.NOT_EVALUATED_NO_MUTATION)
            self.assertEqual(report.primary_result, c.Result.NO_OP if len(selected) == 4 else c.Result.ELIGIBLE)
            self.assert_observation(report)

    def test_A03_one_and_all_proven_divergent_histories(self):
        request, snapshot = fixture()
        graph = (c.CommitFact(CANDIDATE, ("a" * 40,)), c.CommitFact(BEFORE, ("a" * 40,)),
                 c.CommitFact("a" * 40, ()))
        for selected in ((c.DESTINATIONS_A[0],), c.DESTINATIONS_A):
            ancestry = tuple((name, replace(fact, ancestor=False, commits=graph) if name in selected else fact)
                             for name, fact in snapshot.ancestry)
            report = a.evaluate_main_to_domain(request, replace(snapshot, ancestry=ancestry))
            self.assertEqual(report.primary_result, c.Result.STOP_DIVERGED_HISTORY)
            for row, name in zip(report.destinations, request.destinations):
                self.assertEqual(row.before_oid, BEFORE)
                if name in selected:
                    self.assertEqual(row.policy_classification, "DOMAIN_HAS_UNPROMOTED_OR_DIVERGED_HISTORY")
                    self.assertEqual(row.topology.state, c.Predicate.FAIL)
                else:
                    self.assertEqual(row.technical_result, c.Result.ELIGIBLE)
            self.assert_observation(report)

    def test_A04_source_before_and_final_reread_drift(self):
        request, snapshot = fixture()
        newer = replace(snapshot.destinations[0][1], commit_oid="a" * 40)
        changes = [
            replace(snapshot, source=replace(snapshot.source, commit_oid="a" * 40)),
            replace(snapshot, destinations=((request.destinations[0], newer), *snapshot.destinations[1:])),
            replace(snapshot, revalidations=tuple(replace(item, final_sha256="f" * 64)
                     if item.identity == "ref:" + request.destinations[0] else item for item in snapshot.revalidations)),
        ]
        for changed in changes:
            report = a.evaluate_main_to_domain(request, changed)
            self.assertEqual(report.primary_result, c.Result.STOP_STALE_OID)
            self.assertEqual(report.destinations[0].before_oid, BEFORE)
            self.assertEqual(report.candidate_sha, CANDIDATE)
            self.assert_observation(report)

    def test_A05_missing_source_acceptance_ref_check_artifact_and_bad_authority(self):
        request, snapshot = fixture()
        cases = [
            (replace(snapshot, source=None), c.Result.STOP_MISSING_EVIDENCE),
            (replace(snapshot, source_acceptance=None), c.Result.STOP_MISSING_EVIDENCE),
            (replace(snapshot, checks=snapshot.checks[:-1]), c.Result.STOP_REQUIRED_CHECK),
            (replace(snapshot, checks=(replace(snapshot.checks[0], evidence_retained=False),
                                       *snapshot.checks[1:])), c.Result.STOP_MISSING_EVIDENCE),
            (replace(snapshot, source_acceptance=replace(snapshot.source_acceptance,
                verdict=c.failed(c.Result.STOP_AUTHORITY_CONFLICT, "wrong Main acceptance"))),
             c.Result.STOP_AUTHORITY_CONFLICT),
        ]
        for changed, expected in cases:
            report = a.evaluate_main_to_domain(request, changed)
            self.assertEqual(report.primary_result, expected)
            self.assertEqual(len(report.destinations), 4)
            self.assert_observation(report)

    def test_A06_partial_destination_and_global_source_failures(self):
        request, snapshot = fixture()
        target = request.destinations[1]
        partial = replace(snapshot,
            destinations=tuple((name, None if name == target else fact) for name, fact in snapshot.destinations),
            failures=(c.ReadFailure(c.Result.API_ERROR, "destination page timeout", "ref", target),))
        report = a.evaluate_main_to_domain(request, partial)
        self.assertEqual(report.primary_result, c.Result.API_ERROR)
        self.assertEqual(report.destinations[1].identity.state, c.Predicate.UNKNOWN)
        self.assertEqual(report.destinations[0].technical_result, c.Result.ELIGIBLE)
        self.assertEqual(report.destinations[2].technical_result, c.Result.ELIGIBLE)
        self.assert_observation(report)
        global_failure = replace(snapshot, source=None, failures=(
            c.ReadFailure(c.Result.API_ERROR, "source timeout", "source"),))
        report = a.evaluate_main_to_domain(request, global_failure)
        self.assertTrue(all(row.primary_result == c.Result.API_ERROR for row in report.destinations))
        self.assertEqual(report.transition, "NOT_ATTEMPTED")
        self.assert_observation(report)

    def test_A06_partial_failure_cli_seals_nonzero_report(self):
        status, report = synthetic_cli(self, a, c.EVENT_A, lambda snapshot: replace(snapshot, failures=(
            c.ReadFailure(c.Result.API_ERROR, "one destination unavailable", "ref", c.DESTINATIONS_A[2]),)))
        self.assertEqual(status, 1)
        self.assertEqual(report["primary_result"], "API_ERROR")
        self.assertEqual(report["destinations"][0]["technical_result"], "ELIGIBLE")

    def test_A07_open_draft_regular_unrelated_and_known_concurrent_activity(self):
        def pr(number, base, draft=False):
            return {"id": number, "number": number, "state": "open", "draft": draft,
                    "base": {"ref": base, "repo": {"id": c.REPOSITORY_ID}},
                    "head": {"sha": "a" * 40}, "updated_at": c.timestamp(NOW)}
        for target in c.DESTINATIONS_A:
            for draft in (False, True):
                for later_page in (False, True):
                    with self.subTest(target=target, draft=draft, later_page=later_page):
                        data = bootstrap_fixture()
                        request, _, _, client, spy, _ = data
                        page1 = e.endpoint("pulls", page=1)
                        page2 = e.endpoint("pulls", page=2)
                        relevant = pr(555, target, draft)
                        if later_page:
                            spy.routes[page1] = e.Response(200, (("Link", '<https://api.github.com' + page2
                                + '>; rel="next"'),), c.canonical([pr(n, "unrelated-base") for n in range(1, 101)]))
                            spy.routes[page2] = [relevant]
                        else:
                            spy.routes[page1] = [pr(777, "unrelated-base"), relevant]
                        observed = collect_bootstrap(data)
                        report = a.evaluate_main_to_domain(request, observed)
                        self.assertEqual(tuple(name for name, _ in observed.open_prs), c.DESTINATIONS_A)
                        for row, name in zip(report.destinations, c.DESTINATIONS_A):
                            self.assertEqual(row.primary_result, c.Result.STOP_CONFLICTING_PR
                                             if name == target else c.Result.ELIGIBLE)
                            self.assertEqual(dict(observed.open_prs)[name], (555,) if name == target else ())
                        self.assertEqual(report.primary_result, c.Result.STOP_CONFLICTING_PR)
                        self.assertEqual(spy.calls.count(page1), 2)
                        self.assertEqual(spy.calls.count(page2), 2 if later_page else 0)
                        self.assertTrue(all(method == "GET" for method, _, _ in client.trace))
                        self.assert_observation(report)
        data = bootstrap_fixture()
        request, _, _, _, spy, _ = data
        spy.routes[e.endpoint("pulls", page=1)] = [pr(777, "unrelated-base", True)]
        report = a.evaluate_main_to_domain(request, collect_bootstrap(data))
        self.assertEqual(report.primary_result, c.Result.ELIGIBLE)
        self.assert_observation(report)
        native = NativeAuthorities()
        competing = native.add(9301, 904, "Accepted currently active competing refresh")
        native.accepted(competing, "concurrent_operation", {"destination": c.DESTINATIONS_A[0], "active": True}, 9302)
        data = bootstrap_fixture(extra_config={"authority_records": native.frozen_resolutions()})
        request, _, _, client, spy, _ = data
        spy.routes.update(native.routes())
        observed = collect_bootstrap(data)
        report = a.evaluate_main_to_domain(request, observed)
        self.assertEqual(observed.concurrent_operations, (c.DESTINATIONS_A[0],))
        self.assertEqual(report.primary_result, c.Result.STOP_CONCURRENT_OPERATION)
        self.assertEqual(report.destinations[1].primary_result, c.Result.ELIGIBLE)
        self.assertIn(e.endpoint("comment", 9301), spy.calls)
        self.assertNotIn("unpublished local work absent", c.serialize_report(report).decode())
        self.assertTrue(all(method == "GET" for method, _, _ in client.trace))
        self.assert_observation(report)

    def test_A04_changed_before_still_ancestral_at_preparation_and_final_reread(self):
        middle = "a" * 40
        for phase in ("request-preparation", "final-reread"):
            with self.subTest(phase=phase):
                data = bootstrap_fixture()
                request, _, _, client, spy, _ = data
                target = request.destinations[0]
                original_request = c.canonical(c.request_document(request))
                spy.routes[e.endpoint("commit", CANDIDATE)]["parents"] = [{"sha": middle}]
                spy.routes[e.endpoint("commit", middle)] = {"sha": middle, "tree": {"sha": TREE},
                                                            "parents": [{"sha": BEFORE}]}
                path = e.endpoint("ref", target)
                first = spy.routes[path]
                advanced = {**first, "object": {"type": "commit", "sha": middle}}
                if phase == "request-preparation":
                    spy.routes[path] = advanced
                else:
                    spy.routes[path] = [e.Response(200, (), c.canonical(first)), e.Response(200, (), c.canonical(advanced))]
                    spy.queues.add(path)
                observed = collect_bootstrap(data)
                graph = dict(observed.ancestry)[target]
                for before in (BEFORE, middle):
                    proof = replace(graph, before_oid=before)
                    self.assertEqual(c.evaluate_ancestry(proof, before, CANDIDATE,
                        "DOMAIN_HAS_UNPROMOTED_OR_DIVERGED_HISTORY").state, c.Predicate.PASS)
                report = a.evaluate_main_to_domain(request, observed)
                self.assertEqual(report.primary_result, c.Result.STOP_STALE_OID)
                self.assertEqual(report.destinations[0].topology.state, c.Predicate.PASS)
                self.assertEqual((report.destinations[0].before_oid, report.candidate_sha), (BEFORE, CANDIDATE))
                self.assertEqual(report.destinations[0].observed_after_oid, middle)
                self.assertNotIn("STOP_DIVERGED_HISTORY", c.serialize_report(report).decode())
                self.assertEqual(c.canonical(c.request_document(request)), original_request)
                self.assertEqual((report.request_id, report.transaction_id), (request.request_id, request.transaction_id))
                self.assertEqual(spy.calls.count(path), 2)
                self.assertTrue(all(method == "GET" for method, _, _ in client.trace))
                self.assert_observation(report)

    def test_A08_domain_pr_merge_restriction_is_separate_from_topology(self):
        request, snapshot = fixture()
        rules = tuple(replace(rule, require_pr=True, merge_methods=("merge",), compatible=False)
                      for rule in snapshot.rules)
        report = a.evaluate_main_to_domain(request, replace(snapshot, rules=rules))
        self.assertEqual(report.technical_result, c.Result.ELIGIBLE)
        self.assertEqual(report.primary_result, c.Result.STOP_PROTECTION_CONFLICT)
        for row in report.destinations:
            self.assertEqual(row.topology.state, c.Predicate.PASS)
            self.assertEqual(row.protection_compatibility.state, c.Predicate.FAIL)
            self.assertEqual(row.execution_admission, c.Admission.NOT_REQUESTED)
        self.assert_observation(report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
