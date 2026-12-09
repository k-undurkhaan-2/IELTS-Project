"""BG-10 B01-B10 synthetic tests of the Dev-to-Preview production gate."""
from __future__ import annotations
import sys
import base64
import copy
import zlib
import unittest
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from developer.branch_governance import eligibility_core as c
from developer.branch_governance import dev_to_preview as b
from developer.branch_governance import evidence_reader as e
from developer.tests.ci.test_bg_eligibility_core import (
    BEFORE, CANDIDATE, TREE, NOW, ObservationAssertions, authority, fixture, synthetic_cli, reader, NativeAuthorities, bootstrap_fixture, collect_bootstrap,
)

# Exact immutable BG-06 bodies, compressed inline to preserve all original text
# (including cancelled historical registrations) without additional fixture paths.
_REGISTER_BODIES = {
    7377641808: (
        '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'
        'k4lvcrpgmAR9Ofh/GroDGA=='
    ),
    7378763181: (
        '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'
        '/RShexBRfbaETcDKu3X0fzw8jyU='
    ),
    7379945213: (
        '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'
    ),
}


def edit_register_observation(native, identifier):
    """Edit observed content after its original publication/readback; retain all trusted refs."""
    obj = next(item for item in native.comments[85] if item["id"] == identifier)
    original = obj["body"]
    position = original.rfind(".")
    if position <= original.index("\n"):
        raise AssertionError("register fixture requires punctuation beyond the bound heading")
    obj["body"] = original[:position] + "!" + original[position + 1:]
    obj["updated_at"] = "2026-12-04T11:30:00Z"


def dependency_obligation_fixture(*, conflicting_register=None):
    request, snapshot = fixture(c.EVENT_B)
    native = NativeAuthorities()
    dependency_records, policy_refs, obligation_records = [], [], []
    next_id = 8000000000
    def accept(ref, role, bindings):
        nonlocal next_id
        next_id += 1
        return native.accepted(ref, role, bindings, next_id)
    chains = {}
    for issue, ids in c.DEPENDENCY_CHAINS:
        refs, previous = [], "ORIGINAL_SCOPE"
        labels = ("CLEARING", "ACCEPTANCE", "CLOSURE") if issue == 64 else ("A2", "M1", "F1", "CLOSURE")
        for identifier, label in zip(ids, labels):
            body = (f"Issue #{issue} {label}: own accepted technical scope; predecessor={previous}; "
                    f"candidate={CANDIDATE}; tree={TREE}; tested={'a' * 40}; delivered={CANDIDATE}")
            ref = native.add(identifier, issue, body)
            accept(ref, "dependency", {"issue": issue, "candidate_sha": CANDIDATE, "candidate_tree": TREE,
                                      "applicable": True, "technical_scope_accepted": True})
            refs.append(ref); previous = ref.sha256
        chains[issue] = refs
        native.issues[issue].update(state="closed", state_reason="completed")
        delivery = refs[1]
        accept(delivery, "delivery", {"candidate_sha": CANDIDATE, "candidate_tree": TREE,
            "tested_sha": "a" * 40, "tested_tree": TREE, "issue": issue, "applicable": True})
        dependency_records.append({"issue": issue, "chain": [c.document(ref) for ref in refs],
            "applicable": True, "delivery_sha": CANDIDATE, "delivery_tree": TREE,
            "tested_sha": "a" * 40, "tested_tree": TREE, "delivery_binding": c.document(delivery)})
    for identifier, encoded in _REGISTER_BODIES.items():
        body = zlib.decompress(base64.b64decode(encoded)).decode("utf-8")
        ref = native.add(identifier, 85, body, body.splitlines()[0])
        accept(ref, "policy", {"contract_version": "v1"})
        policy_refs.append(c.document(ref))
    original = native.add(7236019909, 79,
        "D0 sections 9, 10(10), 12: original operational resources, production, rollback, Reading and release gates remain later obligations")
    documentation = native.add(7371259843, 85, "U02 DOCUMENT_ONLY accepted; DOC-STATUS remains separately governed")
    main = native.add(810001, 81, "Canonical integration and contribution targets: separate Main promotion authority")
    preview = native.add(890001, 89, "BG10 scope and BG11 successor: separate controlled Preview transition")
    automation = native.add(860001, 86, "BG07 through BG12 retain independent implementation and transition boundaries")
    ref_policy = native.add(1130001, 113, "Prospective transient-ref classification; registered scope without global exemption")
    retention = native.add(6093320768, 81, "BG02 historical lineage and BG13 through BG19 later retention gates")
    authorities = {"C64": chains[64][1], "C79": chains[79][2], "U02": documentation,
        "DOC-STATUS": documentation, "LISTENING-OPS": original, "PRODUCTION-APPROVAL": original,
        "ROLLBACK": original, "READING-APPLICABILITY": original, "RELEASE-DEPLOYMENT": original,
        "MAIN-PROMOTION": main, "PREVIEW": preview, "BG-AUTOMATION": automation,
        "REF-POLICY": ref_policy, "RETENTION/LOCAL-HISTORY": retention}
    for name in c.OBLIGATION_KEYS:
        ref = authorities[name]
        current = name in ("C64", "C79")
        classification = (c.ObligationClass.CURRENT_MANDATORY_PRECONDITION if current
                          else c.ObligationClass.LATER_STAGE_OBLIGATION)
        disposition = {"obligation": name, "controlling_remote_issue": ref.issue_number,
            "controlling_scope_or_acceptance_clause": ref.applicable_clause,
            "affected_node_or_operation": "BG10_OBSERVATION" if current else "LATER_OPERATION",
            "observed_unsatisfied_condition": "Own technical scope accepted" if current else "Separate later gate remains open",
            "reason_required_before_that_node": "Direct integration Scope/AC" if current else "Required only at the controlling later operation",
            "classification": classification.value}
        satisfied = True if current or name == "U02" else None
        accept(ref, "obligation", {"obligation": name, "candidate_sha": CANDIDATE,
            "classification": classification.value, "direct_applicability": current, "satisfied": satisfied})
        obligation_records.append({"disposition": disposition, "satisfied": satisfied,
                                   "direct_applicability": current, "authority": c.document(ref)})
    if conflicting_register is not None:
        # A distinct current observation is frozen after the edit. Original
        # publication refs and their earlier readbacks still bind the old body;
        # the collection identity does not accept the edited publication.
        edit_register_observation(native, conflicting_register)
    config = {"dependency_records": dependency_records, "policy_refs": policy_refs,
              "obligation_records": obligation_records, "authority_records": native.frozen_resolutions()}
    routes = native.routes()
    for issue in (119, 120):
        routes[e.endpoint("issue", issue)] = {"number": issue, "state": "closed", "state_reason": "not_planned",
                                              "body": "Cancelled historical registration; no active authority"}
    client, spy = reader(routes)
    return request, snapshot, config, client, spy, native


class DevToPreviewTest(ObservationAssertions, unittest.TestCase):
    def test_B01_eligible_exact_dev_tree_and_preview(self):
        request, snapshot = fixture(c.EVENT_B)
        report = b.evaluate_dev_to_preview(request, snapshot)
        self.assertEqual(report.primary_result, c.Result.ELIGIBLE)
        self.assertEqual(report.source_ref, "refs/heads/dev/current-mainline")
        self.assertEqual(report.candidate_tree, TREE)
        self.assertEqual(len(report.destinations), 1)
        self.assertEqual(report.destinations[0].destination, "refs/heads/deploy/preview")
        self.assertEqual((report.destinations[0].before_oid, report.destinations[0].planned_after_oid),
                         (BEFORE, CANDIDATE))
        self.assert_observation(report)

    def test_B01_exact_cli_seals_eligible_and_replays(self):
        status, report = synthetic_cli(self, b, c.EVENT_B)
        self.assertEqual(status, 0)
        self.assertEqual(report["primary_result"], "ELIGIBLE")
        self.assertEqual(len(report["destinations"]), 1)

    def test_B02_identical_dev_preview_is_no_op_without_operational_admission(self):
        request, snapshot = fixture(c.EVENT_B, no_op=c.DESTINATIONS_B)
        report = b.evaluate_dev_to_preview(request, replace(snapshot, checks=()))
        self.assertEqual(report.primary_result, c.Result.NO_OP)
        self.assertEqual(report.execution_admission, c.Admission.NO_OP)
        self.assertEqual(report.operation_authorization, c.Authorization.NOT_EVALUATED_NO_MUTATION)
        self.assertEqual(b.CHANNEL_CLASSIFICATION, "LONG_LIVED_NON_AUTHORITATIVE_CHANNEL")
        self.assert_observation(report)

    def test_B03_complete_non_descendant_preview_graph(self):
        request, snapshot = fixture(c.EVENT_B)
        graph = (c.CommitFact(CANDIDATE, ("a" * 40,)), c.CommitFact(BEFORE, ("a" * 40,)),
                 c.CommitFact("a" * 40, ()))
        ancestry = (("deploy/preview", replace(snapshot.ancestry[0][1], ancestor=False, commits=graph)),)
        report = b.evaluate_dev_to_preview(request, replace(snapshot, ancestry=ancestry))
        self.assertEqual(report.primary_result, c.Result.STOP_DIVERGED_HISTORY)
        self.assertEqual(report.destinations[0].policy_classification, "PREVIEW_NOT_ANCESTOR_OF_DEV")
        self.assert_observation(report)

    def test_B04_dev_preview_expiry_and_final_race(self):
        request, snapshot = fixture(c.EVENT_B)
        cases = [
            replace(snapshot, source=replace(snapshot.source, commit_oid="a" * 40)),
            replace(snapshot, destinations=(("deploy/preview", replace(snapshot.destinations[0][1],
                                                                       commit_oid="a" * 40)),)),
            replace(snapshot, completed_at=NOW + timedelta(seconds=301)),
            replace(snapshot, revalidations=(replace(snapshot.revalidations[0], final_sha256="f" * 64),
                                             *snapshot.revalidations[1:])),
        ]
        for changed in cases:
            report = b.evaluate_dev_to_preview(request, changed)
            self.assertEqual(report.primary_result, c.Result.STOP_STALE_OID)
            self.assertEqual(report.candidate_sha, CANDIDATE)
            self.assertEqual(report.destinations[0].before_oid, BEFORE)
            self.assert_observation(report)

    def test_B05_direct_unsatisfied_current_obligation_keeps_all_seven_fields(self):
        request, snapshot = fixture(c.EVENT_B)
        row = c.ObligationDisposition("DIRECT-INTEGRATION", 79, "Direct integration Scope/AC",
            "BG10_OBSERVATION", "Required exact integration evidence failed",
            "Must be satisfied before this exact integration gate",
            c.ObligationClass.CURRENT_MANDATORY_PRECONDITION)
        blocking = c.ObligationEvidence(row, False, True, snapshot.source_acceptance)
        report = b.evaluate_dev_to_preview(request, replace(snapshot, obligations=(*snapshot.obligations, blocking)))
        self.assertEqual(report.primary_result, c.Result.STOP_BLOCKING_OBLIGATION)
        self.assertEqual(c.document(report.obligation_dispositions[-1]), c.document(row))
        self.assertEqual(len(c.document(row)), 7)
        self.assert_observation(report)

    def test_B06_independent_accepted_chains_and_explicit_delivery_binding(self):
        request, snapshot = fixture(c.EVENT_B)
        report = b.evaluate_dev_to_preview(request, snapshot)
        self.assertEqual(report.primary_result, c.Result.ELIGIBLE)
        self.assertEqual(tuple(item.issue for item in snapshot.dependencies), (64, 79))
        for dependency, (_, identifiers) in zip(snapshot.dependencies, c.DEPENDENCY_CHAINS):
            self.assertEqual(tuple(fact.reference.comment_id_or_issue_body_id for fact in dependency.chain), identifiers)
        self.assertNotEqual(snapshot.dependencies[1].tested_sha, snapshot.dependencies[1].delivery_sha)
        self.assertEqual(snapshot.dependencies[1].delivery_tree, TREE)
        self.assertEqual(report.destinations[0].obligations.state, c.Predicate.PASS)
        self.assert_observation(report)

    def test_B07_closed_alone_wrong_revoked_mismatched_and_incomplete_chains(self):
        request, snapshot = fixture(c.EVENT_B)
        dependencies = snapshot.dependencies
        cases = [
            ((), c.Result.STOP_MISSING_EVIDENCE),
            ((replace(dependencies[0], chain=()), dependencies[1]), c.Result.STOP_MISSING_EVIDENCE),
            ((replace(dependencies[0], applicable=False), dependencies[1]), c.Result.STOP_AUTHORITY_CONFLICT),
            ((dependencies[0], replace(dependencies[1], delivery_binding=None)), c.Result.STOP_MISSING_EVIDENCE),
            ((dependencies[0], replace(dependencies[1], delivery_sha="a" * 40)), c.Result.STOP_MISSING_EVIDENCE),
            ((dependencies[0], replace(dependencies[1], chain=(replace(dependencies[1].chain[0],
                verdict=c.failed(c.Result.STOP_AUTHORITY_CONFLICT, "revoked own acceptance")),
                *dependencies[1].chain[1:]))), c.Result.STOP_AUTHORITY_CONFLICT),
        ]
        for changed, expected in cases:
            report = b.evaluate_dev_to_preview(request, replace(snapshot, dependencies=changed))
            self.assertEqual(report.primary_result, expected)
            self.assert_observation(report)
        row = c.ObligationDisposition("UNRESOLVED", 79, "Direct required acceptance", "BG10_OBSERVATION",
            "Acceptance unresolved", "Direct scope requires it now", c.ObligationClass.UNRESOLVED_AUTHORITY)
        pending = c.ObligationEvidence(row, None, True, None)
        report = b.evaluate_dev_to_preview(request, replace(snapshot, obligations=(*snapshot.obligations, pending)))
        self.assertEqual(report.primary_result, c.Result.STOP_MISSING_EVIDENCE)

    def test_B08_native_gitguardian_cannot_be_replaced_by_historical_composite(self):
        request, snapshot = fixture(c.EVENT_B)
        report = b.evaluate_dev_to_preview(request, replace(snapshot, checks=snapshot.checks[:-1]))
        self.assertEqual(report.primary_result, c.Result.STOP_REQUIRED_CHECK)
        for mutation in ({"app_integration_id": 999}, {"run_attempt": 1}, {"status": "in_progress"},
                         {"conclusion": "failure"}, {"engineering_accepted": False}):
            changed = (replace(snapshot.checks[0], **mutation), *snapshot.checks[1:])
            self.assertEqual(b.evaluate_dev_to_preview(request, replace(snapshot, checks=changed)).primary_result,
                             c.Result.STOP_REQUIRED_CHECK)
        additional = c.ReadFailure(c.Result.STOP_MISSING_EVIDENCE,
            "independently required additional validation artifact unavailable", "source-validation")
        self.assertEqual(b.evaluate_dev_to_preview(request, replace(snapshot, failures=(additional,))).primary_result,
                         c.Result.STOP_MISSING_EVIDENCE)
        self.assert_observation(report)

    def test_B09_missing_ref_acceptance_artifact_timeout_and_incomplete_collection(self):
        request, snapshot = fixture(c.EVENT_B)
        for changed, expected in (
            (replace(snapshot, source=None), c.Result.STOP_MISSING_EVIDENCE),
            (replace(snapshot, source_acceptance=None), c.Result.STOP_MISSING_EVIDENCE),
            (replace(snapshot, checks_complete=False), c.Result.STOP_MISSING_EVIDENCE),
            (replace(snapshot, failures=(c.ReadFailure(c.Result.API_ERROR, "timeout", "checks"),)), c.Result.API_ERROR),
        ):
            report = b.evaluate_dev_to_preview(request, changed)
            self.assertEqual(report.primary_result, expected)
            self.assert_observation(report)

    def test_B09_failure_cli_seals_stop_without_write(self):
        status, report = synthetic_cli(self, b, c.EVENT_B, lambda snapshot: replace(snapshot, checks=snapshot.checks[:-1]))
        self.assertEqual(status, 1)
        self.assertEqual(report["primary_result"], "STOP_REQUIRED_CHECK")
        self.assertEqual(report["execution_admission"], "NOT_REQUESTED")

    def test_B10_fourteen_rows_overlay_and_later_gates_are_preserved(self):
        request, snapshot = fixture(c.EVENT_B)
        report = b.evaluate_dev_to_preview(request, snapshot)
        self.assertEqual(tuple(row.obligation for row in report.obligation_dispositions), c.OBLIGATION_KEYS)
        overlay = {"LISTENING-OPS", "PRODUCTION-APPROVAL", "ROLLBACK", "READING-APPLICABILITY",
                   "RELEASE-DEPLOYMENT"}
        for row in report.obligation_dispositions:
            self.assertNotIn(row.controlling_remote_issue, (119, 120))
            if row.obligation in overlay:
                self.assertEqual(row.classification, c.ObligationClass.LATER_STAGE_OBLIGATION)
                self.assertTrue(row.observed_unsatisfied_condition)
        self.assertEqual(report.primary_result, c.Result.ELIGIBLE)
        self.assertEqual({check.check_context for check in snapshot.checks},
                         {*c.ACTIONS_CONTEXTS, "GitGuardian Security Checks"})
        self.assert_observation(report)
        cancelled = replace(snapshot.obligations[4], disposition=replace(
            snapshot.obligations[4].disposition, controlling_remote_issue=119))
        bad = replace(snapshot, obligations=(*snapshot.obligations[:4], cancelled, *snapshot.obligations[5:]))
        self.assertEqual(b.evaluate_dev_to_preview(request, bad).primary_result, c.Result.STOP_AUTHORITY_CONFLICT)


    def test_B06_actual_independent_dependency_and_delivery_authentication(self):
        request, snapshot, config, client, spy, _ = dependency_obligation_fixture()
        dependencies = e._read_dependencies(config, client, request)
        obligations = e._read_obligations(config, client, request)
        report = b.evaluate_dev_to_preview(request, replace(snapshot, dependencies=dependencies, obligations=obligations))
        self.assertEqual(report.primary_result, c.Result.ELIGIBLE)
        self.assertEqual(tuple(item.issue for item in dependencies), (64, 79))
        for item, (issue, ids) in zip(dependencies, c.DEPENDENCY_CHAINS):
            self.assertEqual(tuple(fact.reference.comment_id_or_issue_body_id for fact in item.chain), ids)
            self.assertTrue(all(fact.reference.issue_number == issue for fact in item.chain))
            self.assertEqual((item.delivery_sha, item.delivery_tree), (CANDIDATE, TREE))
            self.assertNotEqual(item.tested_sha, item.delivery_sha)
            self.assertEqual(item.delivery_binding.verdict.state, c.Predicate.PASS)
            self.assertIn(e.endpoint("issue", issue), spy.calls)
            self.assertIn(e.endpoint("comments", issue, page=1), spy.calls)
            for identifier in ids:
                self.assertIn(e.endpoint("comment", identifier), spy.calls)
            for previous, current in zip(item.chain, item.chain[1:]):
                self.assertIn(previous.reference.sha256, e._authority_body(client, current.reference))
        self.assertTrue(all(method == "GET" for method, _, _ in client.trace))
        self.assert_observation(report)

    def test_B07_actual_own_chain_closed_wrong_revoked_mismatched_and_incomplete(self):
        variants = (("closed-without-acceptance", c.Result.STOP_MISSING_EVIDENCE),
            ("wrong-chain", c.Result.STOP_AUTHORITY_CONFLICT), ("revoked", c.Result.STOP_AUTHORITY_CONFLICT),
            ("mismatched-candidate", c.Result.STOP_AUTHORITY_CONFLICT),
            ("incomplete-native-evidence", c.Result.STOP_MISSING_EVIDENCE),
            ("wrong-author", c.Result.STOP_AUTHORITY_CONFLICT))
        for issue in (64, 79):
            for variant, expected in variants:
                with self.subTest(issue=issue, variant=variant):
                    request, _, config, client, spy, native = dependency_obligation_fixture()
                    record = next(item for item in config["dependency_records"] if item["issue"] == issue)
                    ref = record["chain"][0]
                    resolution = next(item for item in config["authority_records"]
                        if item["role"] == "dependency" and item["reference"] == ref)
                    self.assertEqual(spy.routes[e.endpoint("issue", issue)]["state"], "closed")
                    if variant == "closed-without-acceptance": config["authority_records"].remove(resolution)
                    elif variant == "wrong-chain": record["chain"][0] = copy.deepcopy(config["dependency_records"][1 if issue == 64 else 0]["chain"][0])
                    elif variant == "revoked": resolution["revoked"] = True
                    elif variant == "mismatched-candidate": resolution["bindings"]["candidate_sha"] = "f" * 40
                    elif variant == "incomplete-native-evidence": spy.routes[e.endpoint("comment", ref["comment_id_or_issue_body_id"])] = e.Response(404, (), b"{}")
                    else:
                        next(item for item in native.comments[issue] if item["id"] == ref["comment_id_or_issue_body_id"])["user"]["id"] = 99
                        spy.routes.update(native.routes())
                    self.assert_error(expected, lambda: e._read_dependencies(config, client, request))
                    self.assertTrue(all(method == "GET" for method, _, _ in client.trace))

    def test_B07_actual_delivery_binding_cannot_be_substituted(self):
        for variant in ("missing", "wrong-tested", "wrong-delivered"):
            with self.subTest(variant=variant):
                request, snapshot, config, client, _, _ = dependency_obligation_fixture()
                record = config["dependency_records"][1]
                if variant == "wrong-tested":
                    record["tested_sha"] = "f" * 40
                    self.assert_error(c.Result.STOP_AUTHORITY_CONFLICT, lambda: e._read_dependencies(config, client, request))
                    continue
                if variant == "missing": record["delivery_binding"] = None
                else: record["delivery_sha"] = "f" * 40
                dependencies = e._read_dependencies(config, client, request)
                obligations = e._read_obligations(config, client, request)
                report = b.evaluate_dev_to_preview(request, replace(snapshot, dependencies=dependencies, obligations=obligations))
                self.assertEqual(report.primary_result, c.Result.STOP_MISSING_EVIDENCE)
                self.assert_observation(report)

    def test_B10_actual_fourteen_row_register_five_row_overlay_and_later_gates(self):
        request, snapshot, config, client, spy, _ = dependency_obligation_fixture()
        obligations = e._read_obligations(config, client, request)
        dependencies = e._read_dependencies(config, client, request)
        self.assertEqual(tuple(item.disposition.obligation for item in obligations), c.OBLIGATION_KEYS)
        self.assertEqual(len(obligations), 14)
        for identifier, identity in e.REGISTER_IDENTITIES.items():
            ref = next(c.parse_authority(item) for item in config["policy_refs"]
                       if item["comment_id_or_issue_body_id"] == identifier)
            raw = e._authority_body(client, ref).encode()
            self.assertEqual((len(raw), c.digest_bytes(raw)), identity)
            self.assertIn(e.endpoint("comment", identifier), spy.calls)
        overlay = {"LISTENING-OPS", "PRODUCTION-APPROVAL", "ROLLBACK", "READING-APPLICABILITY", "RELEASE-DEPLOYMENT"}
        for item in obligations:
            self.assertNotIn(item.disposition.controlling_remote_issue, (119, 120))
            if item.disposition.obligation in overlay:
                self.assertEqual(item.disposition.controlling_remote_issue, 79)
                self.assertEqual(item.authority.reference.comment_id_or_issue_body_id, 7236019909)
                self.assertEqual(item.disposition.classification, c.ObligationClass.LATER_STAGE_OBLIGATION)
                self.assertFalse(item.direct_applicability)
                self.assertIsNone(item.satisfied)
        report = b.evaluate_dev_to_preview(request, replace(snapshot, dependencies=dependencies, obligations=obligations))
        self.assertEqual(report.primary_result, c.Result.ELIGIBLE)
        self.assertEqual({item.check_context for item in snapshot.checks}, {*c.ACTIONS_CONTEXTS, "GitGuardian Security Checks"})
        for issue in (119, 120):
            self.assertEqual(spy.routes[e.endpoint("issue", issue)]["state_reason"], "not_planned")
            self.assertNotIn(e.endpoint("issue", issue), spy.calls)
        self.assertTrue(all(method == "GET" for method, _, _ in client.trace))
        self.assert_observation(report)

    def test_B10_actual_register_identity_failures_and_direct_unresolved_requirement(self):
        for identifier in e.REGISTER_IDENTITIES:
            for variant, expected in (("missing", c.Result.STOP_MISSING_EVIDENCE),
                    ("wrong-identity", c.Result.STOP_MISSING_EVIDENCE),
                    ("revoked", c.Result.STOP_AUTHORITY_CONFLICT)):
                with self.subTest(identifier=identifier, variant=variant):
                    request, _, config, client, spy, native = dependency_obligation_fixture()
                    ref = next(item for item in config["policy_refs"] if item["comment_id_or_issue_body_id"] == identifier)
                    if variant == "missing": config["policy_refs"].remove(ref)
                    elif variant == "wrong-identity": ref["sha256"] = "f" * 64
                    elif variant == "revoked":
                        next(item for item in config["authority_records"] if item["reference"] == ref)["revoked"] = True
                    self.assert_error(expected, lambda: e._read_obligations(config, client, request))
        request, snapshot, config, client, _, _ = dependency_obligation_fixture()
        row = config["obligation_records"][1]
        row["disposition"]["classification"] = c.ObligationClass.UNRESOLVED_AUTHORITY.value
        row["satisfied"] = None
        accepted = next(item for item in config["authority_records"] if item["role"] == "obligation"
                        and item["bindings"]["obligation"] == "C79")
        accepted["bindings"].update(classification=c.ObligationClass.UNRESOLVED_AUTHORITY.value, satisfied=None)
        obligations = e._read_obligations(config, client, request)
        dependencies = e._read_dependencies(config, client, request)
        report = b.evaluate_dev_to_preview(request, replace(snapshot, dependencies=dependencies, obligations=obligations))
        self.assertEqual(report.primary_result, c.Result.STOP_MISSING_EVIDENCE)
        self.assertTrue(obligations[1].direct_applicability)
        self.assert_observation(report)

    def test_B10_changed_complete_collection_keeps_original_authority_binding(self):
        for identifier in (7378763181, 7379945213):
            with self.subTest(identifier=identifier, variant="complete-collection-drift"):
                request, _, config, client, spy, native = dependency_obligation_fixture()
                original_config = c.canonical(config)
                original_request = c.canonical(c.request_document(request))
                bound_inventory = e._claim_inventory(native.comments[85])
                self.assertEqual(len(e._read_obligations(config, client, request)), 14)
                self.assertTrue(all(item["comment_inventory_sha256"] == bound_inventory
                    for item in config["authority_records"] if item["reference"]["issue_number"] == 85))
                calls_before, records_before = len(spy.calls), len(client.records)
                edit_register_observation(native, identifier)
                spy.routes.update(native.routes())
                self.assertNotEqual(e._claim_inventory(native.comments[85]), bound_inventory)
                observed_obligations = None
                with self.assertRaises(c.DecisionError) as caught:
                    observed_obligations = e._read_obligations(config, client, request)
                self.assertIsNone(observed_obligations)
                self.assertEqual(caught.exception.code, c.Result.STOP_STALE_OID)
                self.assertEqual(caught.exception.reason, "authority/revocation inventory changed")
                self.assertEqual(caught.exception.evidence_refs, ())
                # The first register body's own identity is intact. Its stale
                # complete collection stops before the edited later object is read.
                self.assertIn(e.endpoint("comments", 85, page=1), spy.calls[calls_before:])
                self.assertIn(e.endpoint("comment", 7377641808), spy.calls[calls_before:])
                self.assertNotIn(e.endpoint("comment", identifier), spy.calls[calls_before:])
                ref = c.parse_authority(next(item for item in config["policy_refs"]
                    if item["comment_id_or_issue_body_id"] == identifier))
                self.assertFalse(any(item.kind == "AUTHORITY_BODY" and item.identity == ref.identity
                                     for item in client.records[records_before:]))
                self.assertEqual(c.canonical(config), original_config)
                self.assertEqual(c.canonical(c.request_document(request)), original_request)
                self.assertIsNone(request.authorization)
                self.assertTrue(client.trace)
                self.assertTrue(all(method == "GET" for method, _, _ in client.trace))

    def test_B10_stable_collection_rejects_conflicting_immutable_authority_body(self):
        for identifier in e.REGISTER_IDENTITIES:
            with self.subTest(identifier=identifier, variant="stable-collection-authority-conflict"):
                request, snapshot, config, client, spy, native = dependency_obligation_fixture(
                    conflicting_register=identifier)
                original_config = c.canonical(config)
                original_request = c.canonical(c.request_document(request))
                ref = c.parse_authority(next(item for item in config["policy_refs"]
                    if item["comment_id_or_issue_body_id"] == identifier))
                self.assertEqual((ref.utf8_bytes, ref.sha256), e.REGISTER_IDENTITIES[identifier])
                observed = spy.routes[e.endpoint("comment", identifier)]
                self.assertEqual(len(observed["body"].encode()), ref.utf8_bytes)
                self.assertNotEqual(c.digest_bytes(observed["body"].encode()), ref.sha256)
                self.assertIn(ref.applicable_clause, observed["body"])
                self.assertEqual(observed["created_at"], ref.published_at)
                self.assertGreater(c.utc(observed["updated_at"]), c.utc(ref.observed_at))
                first = client.collection("comments", 85)
                second = client.collection("comments", 85)
                self.assertEqual(first, second)
                self.assertEqual(len(first), spy.routes[e.endpoint("issue", 85)]["comments"])
                self.assertEqual(next(item for item in first if item["id"] == identifier), observed)
                stable_inventory = e._claim_inventory(first)
                self.assertTrue(all(item["comment_inventory_sha256"] == stable_inventory
                    for item in config["authority_records"] if item["reference"]["issue_number"] == 85))
                resolution = next(item for item in config["authority_records"]
                    if item["role"] == "policy" and item["reference"] == c.document(ref))
                readback = c.parse_authority(resolution["readback_authority"])
                self.assertIn(ref.sha256, spy.routes[e.endpoint("comment", readback.comment_id_or_issue_body_id)]["body"])
                self.assertLess(c.utc(readback.published_at), c.utc(observed["updated_at"]))
                observed_obligations = None
                with self.assertRaises(c.DecisionError) as caught:
                    observed_obligations = e._read_obligations(config, client, request)
                self.assertIsNone(observed_obligations)
                error = caught.exception
                self.assertEqual(error.code, c.Result.STOP_AUTHORITY_CONFLICT)
                self.assertEqual(error.reason, "authority author, association, clause or raw identity mismatch")
                self.assertEqual(error.evidence_refs, (ref.identity,))
                self.assertIn(e.endpoint("comment", identifier), spy.calls)
                for previous in e.REGISTER_IDENTITIES:
                    if previous == identifier:
                        break
                    previous_resolution = next(item for item in config["authority_records"]
                        if item["role"] == "policy" and item["reference"]["comment_id_or_issue_body_id"] == previous)
                    self.assertIn(e.endpoint("comment", previous), spy.calls)
                    self.assertIn(e.endpoint("comment", previous_resolution["readback_authority"]["comment_id_or_issue_body_id"]), spy.calls)
                self.assertFalse(any(item.kind == "AUTHORITY_BODY" and item.identity == ref.identity
                                     for item in client.records))
                self.assertEqual(client.collection("comments", 85), first)
                # Carry the actual acquisition failure into production classification.
                # Independent live-OID drift and missing obligations cannot outrank it.
                failure = c.ReadFailure(error.code, error.reason, "obligations", evidence_refs=error.evidence_refs)
                report = b.evaluate_dev_to_preview(request, replace(snapshot, obligations=(),
                    source=replace(snapshot.source, commit_oid="f" * 40), failures=(failure,),
                    unknowns=("current register authority authentication failed",)))
                self.assertEqual(report.primary_result, c.Result.STOP_AUTHORITY_CONFLICT)
                self.assertEqual(report.technical_result, c.Result.STOP_AUTHORITY_CONFLICT)
                self.assertEqual(report.reasons[0], error.as_reason())
                self.assertIn(c.Result.STOP_STALE_OID, [item.code for item in report.reasons])
                self.assertIn(c.Result.STOP_MISSING_EVIDENCE, [item.code for item in report.reasons])
                self.assertEqual(report.obligation_dispositions, ())
                self.assert_observation(report)
                self.assertEqual(c.canonical(config), original_config)
                self.assertEqual(c.canonical(c.request_document(request)), original_request)
                self.assertIsNone(request.authorization)
                self.assertTrue(client.trace)
                self.assertTrue(all(method == "GET" for method, _, _ in client.trace))

    def test_B04_changed_before_still_ancestral_at_preparation_and_final_reread(self):
        middle = "a" * 40
        for phase in ("request-preparation", "final-reread"):
            with self.subTest(phase=phase):
                data = bootstrap_fixture(c.EVENT_B)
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
                        "PREVIEW_NOT_ANCESTOR_OF_DEV").state, c.Predicate.PASS)
                report = b.evaluate_dev_to_preview(request, observed)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
