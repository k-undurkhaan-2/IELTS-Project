"""Deterministic S01-S18 production-interface tests; execute only in V1/V2."""
from __future__ import annotations
import ast
import base64
import copy
import hashlib
import importlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from developer.branch_governance import eligibility_core as c
from developer.branch_governance import evidence_reader as e
from developer.branch_governance.main_to_domain import evaluate_main_to_domain
from developer.branch_governance.dev_to_preview import evaluate_dev_to_preview

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)
CANDIDATE, BEFORE, TREE = "c" * 40, "b" * 40, "d" * 40
BASE_COMMIT = "38aabbd0ac91a93b4a2462018ea0643ccb488040"


def authority(identifier=1001, issue=87, body="Accepted exact synthetic authority.", clause=None):
    raw = body.encode()
    return c.AuthorityRef(c.REPOSITORY_ID, issue, identifier, c.MAINTAINER_ID,
                          "2026-12-04T10:00:00Z", "2026-12-04T11:00:00Z",
                          len(raw), c.digest_bytes(raw), clause or body)


def request_data(event=c.EVENT_A):
    files = tuple(c.ExecutableIdentity(path, c.git_blob(b"x"), 1, c.digest_bytes(b"x"))
                  for path in c.EXECUTABLE_PATHS)
    release = c.ControllerRelease(c.CONTROLLER, c.REPOSITORY_ID, c.CONTRACT_SHA256,
        "refs/heads/ci/master", "e" * 40, "f" * 40, files, c.digest_bytes(c.canonical(files)),
        c.digest_bytes(c.canonical({})), "1" * 64, "2" * 64, "synthetic-invocation",
        c.ENTRYPOINTS, (c.EVENT_A, c.EVENT_B))
    destinations = c.DESTINATIONS_A if event == c.EVENT_A else c.DESTINATIONS_B
    return {
        "schema": "ieltmps.bg.request.v1", "contract_version": "v1", "event": event,
        "transaction_id": "synthetic-transaction", "request_id": "synthetic-request",
        "repository_id": c.REPOSITORY_ID,
        "controller_acceptance": {"authority": c.document(authority()), "release": c.document(release)},
        "candidate_sha": CANDIDATE, "destinations": list(destinations),
        "before_oids": dict.fromkeys(destinations, BEFORE),
        "source_acceptance": {"authority": c.document(authority(1002)), "candidate_sha": CANDIDATE,
                              "candidate_tree": TREE},
        "evidence_refs": [], "authorization": None,
    }


def fixture(event=c.EVENT_A, *, no_op=()):
    data = request_data(event)
    for destination in no_op:
        data["before_oids"][destination] = CANDIDATE
    request = c.parse_request(c.canonical(data), event)
    good = c.passed("synthetic authenticated evidence")
    acceptance = c.AuthorityFact(request.controller_acceptance.authority, good)
    source_acceptance = c.AuthorityFact(request.source_acceptance.authority, good, CANDIDATE, TREE)
    binding = c.ControllerBinding(request.controller_acceptance.release, acceptance,
        c.AuthorityFact(authority(1003), good), good, good, good, c.canonical({}), NOW,
        c.digest_bytes(c.canonical(c.request_document(request))))
    refs = tuple((target, c.RefFact("refs/heads/" + target, request.before(target), TREE, NOW))
                 for target in request.destinations)
    graph = (c.CommitFact(CANDIDATE, (BEFORE,)), c.CommitFact(BEFORE, ()))
    ancestry = tuple((target, c.AncestryFact(request.before(target), CANDIDATE, True, True,
                       "COMPLETE_PARENT_GRAPH", commits=graph)) for target in request.destinations)
    checks = []
    for index, (name, app) in enumerate(c.C8):
        external = app != 15368
        checks.append(c.CheckEvidence(c.REPOSITORY_ID, CANDIDATE, app, name, 2000 + index,
            "https://github.com/" + c.REPOSITORY + "/runs/" + str(2000 + index), 44,
            None if external else c.REPOSITORY_ID, None if external else ".github/workflows/ci.yml",
            None if external else 328374776, None if external else CANDIDATE,
            None if external else "a" * 40, None if external else 123, None if external else 2,
            None if external else 123, None if external else 2,
            "NOT_APPLICABLE_EXTERNAL_APP" if external else "push",
            "completed", "success", NOW, authority(1004), True, True, True))
    rules = tuple(c.RuleFact(target, 3000 + index, "Repository", "active",
        ("refs/heads/" + target,), (), False, tuple(c.RequiredCheck(*check) for check in c.C2),
        False, (), (), False, True, True, str(index + 1) * 64)
        for index, target in enumerate(request.destinations))
    obligations, dependencies = (), ()
    if request.path == "B":
        obligations = tuple(c.ObligationEvidence(c.ObligationDisposition(
            name, 79 if name not in ("C64", "REF-POLICY") else (64 if name == "C64" else 113),
            "Accepted controlling Scope/AC and BG-06 overlay",
            "BG10_OBSERVATION" if name in ("C64", "C79") else "LATER_OPERATION",
            "None in accepted technical scope" if name in ("C64", "C79") else "Applicable future gate unresolved",
            "Direct integration acceptance" if name in ("C64", "C79") else "Required before its later operation",
            c.ObligationClass.CURRENT_MANDATORY_PRECONDITION if name in ("C64", "C79")
            else c.ObligationClass.LATER_STAGE_OBLIGATION),
            True if name in ("C64", "C79") else None, name in ("C64", "C79"), source_acceptance)
            for name in c.OBLIGATION_KEYS)
        dependencies = tuple(c.DependencyAcceptance(issue,
            tuple(c.AuthorityFact(authority(number, issue), good) for number in numbers),
            True, CANDIDATE, TREE, "a" * 40, TREE, source_acceptance)
            for issue, numbers in c.DEPENDENCY_CHAINS)
    rereads = tuple(c.Revalidation(name, "1" * 64, "1" * 64, NOW, destination)
        for name, destination in (
            ("source", None), ("authority", None), ("controller", None), ("capability", None),
            *(("ref:" + target, target) for target in request.destinations)))
    snapshot = c.EvidenceSnapshot(binding, NOW, NOW, NOW, NOW + timedelta(seconds=300),
        c.RefFact(request.source_ref, CANDIDATE, TREE, NOW), refs, source_acceptance, ancestry,
        tuple(checks), True, rules, tuple((target, True) for target in request.destinations),
        tuple((target, ()) for target in request.destinations), (), obligations, dependencies,
        rereads, refs, (("contract", c.CONTRACT_SHA256),), (), ())
    return request, snapshot


def evaluate(request, snapshot):
    return (evaluate_main_to_domain if request.path == "A" else evaluate_dev_to_preview)(request, snapshot)


class FakeClock:
    def __init__(self, now=NOW):
        self.value, self.delays = now, []

    def now(self):
        return self.value

    def sleep(self, seconds):
        self.delays.append(seconds)
        self.value += timedelta(seconds=seconds)


class FakeEndpoints:
    """Only known fixed read paths can be consumed; never a network fallback."""
    def __init__(self, routes):
        self.routes, self.calls = dict(routes), []
        self.queues = {path for path, value in routes.items() if isinstance(value, list)
                       and any(isinstance(item, (Exception, e.Response)) for item in value)}

    def __call__(self, path, headers):
        self.calls.append(path)
        if path not in self.routes:
            raise AssertionError("unexpected read endpoint: " + path)
        value = self.routes[path]
        if path in self.queues:
            value = value.pop(0)
        if isinstance(value, Exception):
            raise value
        return value if isinstance(value, e.Response) else e.Response(200, (), c.canonical(value))


def reader(routes, clock=None):
    clock = clock or FakeClock()
    credential = e.ReadCredential("synthetic-read-token", c.digest_bytes(b"synthetic-read-token"),
        (c.REPOSITORY_ID,), tuple((name, "read") for name in e.READ_PERMISSIONS),
        NOW + timedelta(hours=1), 123456, authority(9001))
    transport = FakeEndpoints(routes)
    return e.ReadClient(credential, clock, transport), transport


def authority_routes(reference=None, body="Accepted exact synthetic authority."):
    ref = reference or authority(body=body)
    issue_url = "https://api.github.com/repos/" + c.REPOSITORY + "/issues/" + str(ref.issue_number)
    item = {"id": ref.comment_id_or_issue_body_id, "issue_url": issue_url, "user": {"id": c.MAINTAINER_ID},
            "author_association": "OWNER", "created_at": ref.published_at,
            "updated_at": ref.published_at, "body": body}
    issue = {"id": 500, "number": ref.issue_number, "url": issue_url, "body": "Issue scope"}
    return ref, {
        e.endpoint("issue", ref.issue_number): issue,
        e.endpoint("comment", ref.comment_id_or_issue_body_id): item,
        e.endpoint("comments", ref.issue_number, page=1): [item],
    }



class NativeAuthorities:
    """Inline native bodies and complete pages for real authority acquisition."""
    def __init__(self):
        self.issues, self.comments, self.resolutions = {}, {}, []

    def add(self, identifier, issue, body, clause=None):
        ref, routes = authority_routes(authority(identifier, issue, body, clause), body)
        self.issues.setdefault(issue, routes[e.endpoint("issue", issue)])
        self.comments.setdefault(issue, []).append(routes[e.endpoint("comment", identifier)])
        return ref

    def accepted(self, ref, role, bindings, identifier):
        readback = self.add(identifier, ref.issue_number,
                            "PUBLICATION_READBACK_CLOSED " + ref.sha256)
        item = {"reference": c.document(ref), "role": role, "status": "ACCEPTED",
                "publication_readback": "CLOSED", "readback_authority": c.document(readback),
                "revoked": False, "contradictory": False, "bindings": bindings}
        self.resolutions.append(item)
        return item

    def frozen_resolutions(self):
        for item in self.resolutions:
            issue = item["reference"]["issue_number"]
            item["issue_body_sha256"] = c.digest_bytes(self.issues[issue]["body"].encode())
            item["comment_inventory_sha256"] = e._claim_inventory(self.comments[issue])
        return copy.deepcopy(self.resolutions)

    def effective(self, ref, identifier, role, bindings, **changes):
        issue = ref.issue_number
        body_hash = c.digest_bytes(self.issues[issue]["body"].encode())
        inventory = e._claim_inventory(self.comments[issue])
        data = {"reference": c.document(ref), "role": role, "bindings": bindings,
                "status": "ACCEPTED", "publication_readback": "CLOSED", "revoked": False,
                "superseded": False, "contradictory": False, "issue_body_sha256": body_hash,
                "comment_inventory_sha256": inventory, "readback_issue_body_sha256": body_hash,
                "readback_comment_inventory_sha256": inventory, **changes}
        body = ("PUBLICATION_READBACK_CLOSED DELIVERED_CONTROLLER_ACCEPTED " + ref.sha256 + "\n"
                "<!-- BEGIN BG-AUTHORITY-RESOLUTION-V1 -->\n" + c.canonical(data).decode()
                + "<!-- END BG-AUTHORITY-RESOLUTION-V1 -->\n")
        return self.add(identifier, issue, body)

    def routes(self):
        routes = {}
        for issue, native in self.issues.items():
            comments = self.comments[issue]
            routes[e.endpoint("issue", issue)] = {**native, "comments": len(comments)}
            for item in comments:
                routes[e.endpoint("comment", item["id"])] = copy.deepcopy(item)
            pages = [comments[i:i + 100] for i in range(0, len(comments), 100)] or [[]]
            for page, batch in enumerate(pages, 1):
                headers = () if page == len(pages) else (("Link", '<https://api.github.com'
                    + e.endpoint("comments", issue, page=page + 1) + '>; rel="next"'),)
                routes[e.endpoint("comments", issue, page=page)] = e.Response(200, headers, c.canonical(batch))
        return routes


def bootstrap_fixture(event=c.EVENT_A, *, role_changes=None, extra_config=None):
    """Only local release/environment admission is stubbed by callers.

    Repository, capability, remote executable bytes, release/request authority,
    resolution/readback and complete inventories use the production readers.
    """
    request, snapshot = fixture(event)
    native = NativeAuthorities()
    cap = native.add(9001, 903, "Accepted confined synthetic observer")
    client, _ = reader({})
    credential = replace(client.credential, permissions=tuple(sorted(client.credential.permissions)),
                         issuance_authority=cap)
    cap_bindings = {"token_sha256": credential.token_sha256, "principal_id": credential.principal_id,
                    "repository_ids": [c.REPOSITORY_ID], "permissions": dict(credential.permissions)}
    native.accepted(cap, "capability", cap_bindings, 9002)
    config = {"schema": "ieltmps.bg.context.v1", "repository_id": c.REPOSITORY_ID, "host": e.API_HOST,
        "release_root": str(ROOT), "report_root": str(ROOT.parent), "invocation_identity": "synthetic-invocation",
        "environment": {}, "capability": {**cap_bindings, "expires_at": c.timestamp(credential.expires_at),
            "issuance_authority": c.document(cap), "no_bypass": True, "no_deploy_keys": True,
            "no_inherited_write": True}, "authority_records": native.frozen_resolutions(),
        "source_records": [], "check_records": [], "obligation_records": [], "dependency_records": [],
        "policy_refs": [], "accepted_rule_digests": [], "administration_evidence": None,
        "future_permission": {"state": "UNAVAILABLE", "authority": None},
        "exact_before": {"state": "UNAVAILABLE", "authority": None}, **(extra_config or {})}
    config["authority_records"] = native.frozen_resolutions() + (extra_config or {}).get("authority_records", [])
    files = tuple(c.ExecutableIdentity(path, c.git_blob((ROOT / path).read_bytes()),
        len((ROOT / path).read_bytes()), c.digest_bytes((ROOT / path).read_bytes())) for path in c.EXECUTABLE_PATHS)
    release = replace(request.controller_acceptance.release, executables=files,
        executable_manifest_sha256=c.digest_bytes(c.canonical(files)), configuration_sha256=c.digest_bytes(c.canonical(config)))
    release_body = "\n".join((c.CONTROLLER, c.CONTRACT_SHA256, release.source_commit, release.source_tree,
        release.executable_manifest_sha256, release.configuration_sha256, release.python_sha256,
        release.environment_sha256, release.invocation_identity, *c.ENTRYPOINTS, c.EVENT_A, c.EVENT_B))
    acceptance = native.add(9101, 901, release_body)
    request = replace(request, controller_acceptance=replace(request.controller_acceptance,
                                                            authority=acceptance, release=release))
    requestor = native.add(9201, 902, c.digest_bytes(c.canonical(c.request_document(request))) + " " + event)
    changes = role_changes or {}
    release_readback = native.effective(acceptance, 9102, "controller", e._controller_bindings(release),
                                        **changes.get("controller", {}))
    request_readback = native.effective(requestor, 9202, "request", e._request_bindings(request),
                                        **changes.get("request", {}))
    context = {"configuration": config, "request_authority": c.document(requestor),
               "release_readback": c.document(release_readback), "request_readback": c.document(request_readback)}
    routes = native.routes()
    routes.update({e.endpoint("repository"): {"id": c.REPOSITORY_ID, "permissions": {"push": False}},
        e.endpoint("installation_repositories", page=1): {"total_count": 1, "repositories": [{"id": c.REPOSITORY_ID}]},
        e.endpoint("commit", release.source_commit): {"sha": release.source_commit, "tree": {"sha": release.source_tree}},
        e.endpoint("tree", release.source_tree): {"sha": release.source_tree, "truncated": False,
            "tree": [{"path": "developer", "type": "tree", "sha": "4" * 40}]},
        e.endpoint("tree", "4" * 40): {"sha": "4" * 40, "truncated": False,
            "tree": [{"path": "branch_governance", "type": "tree", "sha": "5" * 40}]},
        e.endpoint("tree", "5" * 40): {"sha": "5" * 40, "truncated": False,
            "tree": [{"path": Path(item.path).name, "type": "blob", "sha": item.git_blob} for item in files]},
        e.endpoint("pulls", page=1): []})
    for item in files:
        routes[e.endpoint("blob", item.git_blob)] = {"sha": item.git_blob, "encoding": "base64",
            "content": base64.b64encode((ROOT / item.path).read_bytes()).decode()}
    for ref, oid in [(request.source_ref, CANDIDATE), *((name, BEFORE) for name in request.destinations)]:
        routes[e.endpoint("ref", ref)] = {"ref": ref if ref.startswith("refs/") else "refs/heads/" + ref,
                                         "object": {"type": "commit", "sha": oid}}
    routes[e.endpoint("commit", CANDIDATE)] = {"sha": CANDIDATE, "tree": {"sha": TREE}, "parents": [{"sha": BEFORE}]}
    routes[e.endpoint("commit", BEFORE)] = {"sha": BEFORE, "tree": {"sha": TREE}, "parents": []}
    spy = FakeEndpoints(routes)
    client = e.ReadClient(credential, FakeClock(), spy)
    return request, snapshot, context, client, spy, native


def collect_bootstrap(fixture_data, *, ref_reader=None, before_collect=None):
    request, snapshot, context, client, spy, native = fixture_data
    with mock.patch.dict(os.environ, {e.TOKEN_ENV: client.credential.token}, clear=True), \
            mock.patch.object(e, "_local_release", return_value=ROOT):
        binding = e.authenticate_context(e.parse_context(c.canonical(context)), request, client)
        # The tests below isolate acquisition and exact identity, with separately
        # supplied compatible future-boundary fixtures; no writer is installed.
        binding = replace(binding, future_permission_boundary=c.passed("synthetic separate boundary"),
                          exact_before_mechanism=c.passed("synthetic separate mechanism"))
        if before_collect:
            before_collect(client, spy)
        def rules(target, _config, _reader):
            return ((replace(snapshot.rules[0], destination=target),), "1" * 64)
        original_ref_reader = e._read_ref
        with mock.patch.object(e, "_read_source", return_value=snapshot.source_acceptance), \
                mock.patch.object(e, "_read_checks", return_value=snapshot.checks), \
                mock.patch.object(e, "_read_obligations", return_value=snapshot.obligations), \
                mock.patch.object(e, "_read_dependencies", return_value=snapshot.dependencies), \
                mock.patch.object(e, "_read_rules", side_effect=rules), \
                mock.patch.object(e, "_read_ref", side_effect=ref_reader or original_ref_reader):
            return e.collect_observation(request, binding, client, client.clock)


def create_store(root, request):
    digest = request.controller_acceptance.release.configuration_sha256
    (root / "store.json").write_bytes(c.canonical({"schema": "ieltmps.bg.observation-store.v1",
        "repository_id": c.REPOSITORY_ID, "configuration_sha256": digest}))
    return e.ObservationReportStore(root, digest)


def sealed_fixture(request, snapshot):
    raw = c.serialize_report(evaluate(request, snapshot))
    return c.SealedReport(request.transaction_id, request.request_id,
                         c.digest_bytes(c.canonical(c.request_document(request))), raw, c.seal_report(raw))


class ObservationAssertions:
    def assert_observation(self, report):
        self.assertFalse(report.request_sent)
        self.assertNotEqual(report.execution_admission, c.Admission.ADMITTED)
        self.assertNotEqual(report.transition, "PARTIAL_TRANSITION")
        self.assertEqual(c.seal_report(c.serialize_report(report)).sha256,
                         c.digest_bytes(c.serialize_report(report)))
        for row in report.destinations:
            self.assertFalse(row.request_sent)
            self.assertIn(row.transition, ("NOT_ATTEMPTED", "NO_OP"))
            self.assertIn(row.operation_authorization, (
                c.Authorization.NOT_REQUESTED, c.Authorization.NOT_EVALUATED_NO_MUTATION))
            self.assertNotEqual(row.execution_admission, c.Admission.ADMITTED)

    def assert_error(self, code, call):
        with self.assertRaises(c.DecisionError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)


class SharedContractTest(ObservationAssertions, unittest.TestCase):
    def test_S01_strict_raw_json_and_exact_types(self):
        valid = c.canonical(request_data())
        variants = [b"\xff", b"\xef\xbb\xbf" + valid, valid + b"{}", b" " * 65537,
                    valid.replace(b'"repository_id":1291380282', b'"repository_id":true'),
                    valid.replace(b'"repository_id":1291380282', b'"repository_id":"1291380282"'),
                    valid.replace(b'"repository_id":1291380282', b'"repository_id":NaN'),
                    valid.replace(b'"repository_id":1291380282', b'"repository_id":1e999'),
                    valid.replace(b'"repository_id":1291380282', b'"repository_id":1.2'),
                    valid.replace(b'"repository_id":1291380282', b'"repository_id":1291380282,"repository_id":1291380282'),
                    valid.replace(b'"authorization":null', b'"authorization":null,"unknown":0')]
        for raw in variants:
            with self.subTest(raw=raw[:48]):
                self.assert_error(c.Result.STOP_INVALID_INPUT, lambda raw=raw: c.parse_request(raw, c.EVENT_A))
        exact = valid + b" " * (65536 - len(valid))
        self.assertEqual(c.parse_request(exact, c.EVENT_A).repository_id, c.REPOSITORY_ID)
        self.assert_error(c.Result.STOP_INVALID_INPUT, lambda: c.parse_request(exact + b" ", c.EVENT_A))

    def test_S02_closed_fixed_request_and_no_admit_handler(self):
        mutations = [
            ("repository_id", 1), ("event", "BG07_ADMIT_A_V1"), ("event", "BG07_ADMIT_B_V1"),
            ("source_ref", "refs/heads/dev/current-mainline"), ("candidate_sha", "0" * 40),
            ("candidate_sha", CANDIDATE[:7]), ("candidate_sha", "A" * 40),
            ("candidate_sha", "main~1"), ("destinations", list(reversed(c.DESTINATIONS_A))),
            ("destinations", [*c.DESTINATIONS_A, "main"]), ("authorization", {"approved": True}),
        ]
        for key, value in mutations:
            data = request_data()
            data[key] = value
            with self.subTest(field=key, value=value):
                self.assert_error(c.Result.STOP_INVALID_INPUT, lambda: c.parse_request(c.canonical(data), c.EVENT_A))
        for remove in ("authorization", "source_acceptance", "controller_acceptance"):
            data = request_data()
            del data[remove]
            self.assert_error(c.Result.STOP_INVALID_INPUT, lambda: c.parse_request(c.canonical(data), c.EVENT_A))
        for text in ("", "x" * 129, "中文", "bad/request"):
            data = request_data()
            data["request_id"] = text
            self.assert_error(c.Result.STOP_INVALID_INPUT, lambda: c.parse_request(c.canonical(data), c.EVENT_A))
        data = request_data()
        data["evidence_refs"] = [c.document(authority())] * 2
        self.assert_error(c.Result.STOP_INVALID_INPUT, lambda: c.parse_request(c.canonical(data), c.EVENT_A))
        for bad in ("wrong-controller", False):
            data = request_data()
            data["controller_acceptance"]["release"]["controller"] = bad
            self.assert_error(c.Result.STOP_INVALID_INPUT, lambda: c.parse_request(c.canonical(data), c.EVENT_A))

    def test_S03_raw_authority_authentication_and_mismatch(self):
        ref, routes = authority_routes()
        client, transport = reader(routes)
        self.assertEqual(e.authenticate_authority(ref, client).verdict.state, c.Predicate.PASS)
        self.assertEqual(len(transport.calls), 3)
        mutations = [
            ("user", {"id": 12}), ("author_association", "NONE"),
            ("body", "edited"), ("issue_url", "https://api.github.com/repos/other/repo/issues/87"),
            ("created_at", "2026-12-04T09:00:00Z"),
        ]
        for key, value in mutations:
            ref, routes = authority_routes()
            routes[e.endpoint("comment", ref.comment_id_or_issue_body_id)] = {
                **routes[e.endpoint("comment", ref.comment_id_or_issue_body_id)], key: value}
            client, _ = reader(routes)
            with self.subTest(field=key):
                self.assert_error(c.Result.STOP_AUTHORITY_CONFLICT,
                                  lambda: e.authenticate_authority(ref, client))
        for field, value in (("utf8_bytes", ref.utf8_bytes + 1), ("sha256", "a" * 64)):
            client, _ = reader(authority_routes()[1])
            self.assert_error(c.Result.STOP_AUTHORITY_CONFLICT,
                              lambda: e.authenticate_authority(replace(ref, **{field: value}), client))

    def test_S03_pending_revoked_and_conflicting_resolution(self):
        ref, routes = authority_routes()
        issue = routes[e.endpoint("issue", 87)]
        comments = tuple(routes[e.endpoint("comments", 87, page=1)])
        good = {"status": "ACCEPTED", "publication_readback": "CLOSED", "revoked": False,
                "contradictory": False, "issue_body_sha256": c.digest_bytes(issue["body"].encode()),
                "comment_inventory_sha256": e._claim_inventory(comments)}
        for field, value, result in (
            ("status", "PENDING", c.Result.STOP_MISSING_EVIDENCE),
            ("publication_readback", "PENDING", c.Result.STOP_MISSING_EVIDENCE),
            ("revoked", True, c.Result.STOP_AUTHORITY_CONFLICT),
            ("contradictory", True, c.Result.STOP_AUTHORITY_CONFLICT),
            ("comment_inventory_sha256", "f" * 64, c.Result.STOP_STALE_OID)):
            client, _ = reader(routes)
            self.assert_error(result, lambda: e.authenticate_authority(ref, client, {**good, field: value}))
        request, snapshot = fixture()
        bad = replace(snapshot.binding, release=replace(snapshot.binding.release, configuration_sha256="f" * 64))
        report = evaluate(request, replace(snapshot, binding=bad))
        self.assertEqual(report.primary_result, c.Result.STOP_AUTHORITY_CONFLICT)
        self.assert_observation(report)


    def test_S04_missing_noncommit_refs_graph_and_pagination(self):
        for response in (e.Response(404, (), b"{}"),
                         {"ref": "refs/heads/main", "object": {"type": "tag", "sha": CANDIDATE}}):
            client, _ = reader({e.endpoint("ref", "refs/heads/main"): response})
            self.assert_error(c.Result.STOP_MISSING_EVIDENCE, lambda: e._read_ref("refs/heads/main", client))
        request, snapshot = fixture()
        incomplete = c.AncestryFact(BEFORE, CANDIDATE, None, False, "COMPLETE_PARENT_GRAPH",
                                    commits=(c.CommitFact(CANDIDATE, ("a" * 40,)),))
        report = evaluate(request, replace(snapshot, ancestry=tuple((target, incomplete)
                           for target in request.destinations)))
        self.assertEqual(report.primary_result, c.Result.STOP_MISSING_EVIDENCE)
        truncated = replace(incomplete, proof="AUTHORITATIVE_COMPARE", ancestor=True, merge_base=BEFORE)
        self.assertEqual(c.evaluate_ancestry(truncated, BEFORE, CANDIDATE, "diverged").state, c.Predicate.UNKNOWN)
        for resource, args, key in (("pulls", (), None), ("checks", (CANDIDATE,), "check_runs"),
                                    ("comments", (87,), None), ("rulesets", (), None)):
            batch = [{"id": index + 1} for index in range(100)]
            page = batch if key is None else {"total_count": 101, key: batch}
            client, _ = reader({e.endpoint(resource, *args, page=1): e.Response(200, (), c.canonical(page)),
                                e.endpoint(resource, *args, page=2): e.Response(404, (), b"{}")})
            with self.subTest(resource=resource):
                self.assert_error(c.Result.STOP_MISSING_EVIDENCE, lambda: client.collection(resource, *args, key=key))

    def test_S04_complete_graph_and_all_pages_are_consumed(self):
        routes = {e.endpoint("commit", CANDIDATE): {"sha": CANDIDATE, "parents": [{"sha": BEFORE}]},
                  e.endpoint("commit", BEFORE): {"sha": BEFORE, "parents": []},
                  e.endpoint("pulls", page=1): e.Response(200, (), c.canonical([{"id": i} for i in range(1, 101)])),
                  e.endpoint("pulls", page=2): e.Response(200, (), c.canonical([{"id": 101}]))}
        client, transport = reader(routes)
        graph = e._read_graph(BEFORE, CANDIDATE, client)
        self.assertEqual(c.evaluate_ancestry(graph, BEFORE, CANDIDATE, "diverged").state, c.Predicate.PASS)
        self.assertEqual(len(client.collection("pulls")), 101)
        self.assertIn(e.endpoint("pulls", page=2), transport.calls)

    def test_S05_lifetime_boundary_final_reread_and_identity_drift(self):
        request, snapshot = fixture()
        for age, expected in ((300, c.Result.ELIGIBLE), (300.000001, c.Result.STOP_STALE_OID)):
            end = NOW + timedelta(seconds=age)
            changed = replace(snapshot, completed_at=end, revalidations=tuple(
                replace(item, observed_at=end) for item in snapshot.revalidations))
            report = evaluate(request, changed)
            self.assertEqual(report.primary_result, expected)
            self.assert_observation(report)
        for change in (
            replace(snapshot, source=replace(snapshot.source, commit_oid="a" * 40)),
            replace(snapshot, destinations=tuple((name, replace(fact, commit_oid="a" * 40))
                                                 for name, fact in snapshot.destinations)),
            replace(snapshot, revalidations=(replace(snapshot.revalidations[0], final_sha256="2" * 64),
                                             *snapshot.revalidations[1:])),
            replace(snapshot, completed_at=NOW + timedelta(seconds=31)),
        ):
            self.assertEqual(evaluate(request, change).primary_result, c.Result.STOP_STALE_OID)
        historical = replace(request.source_acceptance.authority, published_at="2020-01-01T00:00:00Z")
        data = c.request_document(request)
        data["source_acceptance"]["authority"] = c.document(historical)
        old_request = c.parse_request(c.canonical(data), request.event)
        old_snapshot = replace(snapshot, source_acceptance=replace(snapshot.source_acceptance, reference=historical),
            binding=replace(snapshot.binding, request_sha256=c.digest_bytes(c.canonical(data))))
        self.assertEqual(evaluate(old_request, old_snapshot).primary_result, c.Result.ELIGIBLE)

    def test_S06_wrong_native_bindings_and_attempts(self):
        request, snapshot = fixture()
        mutations = [
            {"repository_id": 1}, {"candidate_sha": "a" * 40}, {"app_integration_id": 17},
            {"check_context": "Different context"}, {"workflow_path": None}, {"executing_blob": None},
            {"event": "unaccepted_event"}, {"run_attempt": 1}, {"current_run_id": 999},
            {"engineering_accepted": False}, {"provider_authenticated": False},
        ]
        for mutation in mutations:
            changed = replace(snapshot.checks[0], **mutation)
            report = evaluate(request, replace(snapshot, checks=(changed, *snapshot.checks[1:])))
            with self.subTest(mutation=mutation):
                self.assertEqual(report.primary_result, c.Result.STOP_REQUIRED_CHECK)
                self.assert_observation(report)
        duplicates = (snapshot.checks[0], replace(snapshot.checks[0], native_id=5555), *snapshot.checks[1:])
        self.assertEqual(evaluate(request, replace(snapshot, checks=duplicates)).primary_result, c.Result.STOP_REQUIRED_CHECK)
        mixed = replace(snapshot.checks[0], run_id=456, current_run_id=456)
        self.assertEqual(evaluate(request, replace(snapshot, checks=(mixed, *snapshot.checks[1:]))).primary_result,
                         c.Result.STOP_REQUIRED_CHECK)

    def test_S06_newer_pending_or_failed_attempt_cannot_hide_behind_green(self):
        request, snapshot = fixture()
        for conclusion, status in ((None, "in_progress"), ("failure", "completed")):
            newer = replace(snapshot.checks[0], native_id=5000, run_attempt=3, current_run_attempt=3,
                            status=status, conclusion=conclusion, native_satisfied=False)
            old = replace(snapshot.checks[0], superseded=True, current_run_attempt=3)
            report = evaluate(request, replace(snapshot, checks=(old, newer, *snapshot.checks[1:])))
            self.assertEqual(report.primary_result, c.Result.STOP_REQUIRED_CHECK)
            self.assert_observation(report)

    def test_S07_native_and_engineering_are_independent(self):
        request, snapshot = fixture()
        for conclusion in ("neutral", "skipped", "failure", None):
            changed = replace(snapshot.checks[0], conclusion=conclusion)
            self.assertEqual(evaluate(request, replace(snapshot, checks=(changed, *snapshot.checks[1:]))).primary_result,
                             c.Result.STOP_REQUIRED_CHECK)
        for conclusion in ("neutral", "skipped"):
            external = replace(snapshot.checks[-1], conclusion=conclusion)
            self.assertEqual(evaluate(request, replace(snapshot, checks=(*snapshot.checks[:-1], external))).primary_result,
                             c.Result.ELIGIBLE)
            for mutation in ({"engineering_accepted": False}, {"native_satisfied": False},
                             {"acceptance_authority": None}):
                bad = replace(external, **mutation)
                self.assertEqual(evaluate(request, replace(snapshot, checks=(*snapshot.checks[:-1], bad))).primary_result,
                                 c.Result.STOP_REQUIRED_CHECK)
        self.assertEqual(evaluate(request, replace(snapshot, checks=snapshot.checks[:-1])).primary_result,
                         c.Result.STOP_REQUIRED_CHECK)
        legacy = replace(snapshot.checks[-1], legacy_status=True, provider_authenticated=False)
        self.assertEqual(evaluate(request, replace(snapshot, checks=(*snapshot.checks[:-1], legacy))).primary_result,
                         c.Result.STOP_REQUIRED_CHECK)
        artifact = replace(snapshot.checks[0], evidence_retained=False)
        self.assertEqual(evaluate(request, replace(snapshot, checks=(artifact, *snapshot.checks[1:]))).primary_result,
                         c.Result.STOP_MISSING_EVIDENCE)

    def test_S08_bounded_transport_retries_recovery_and_exhaustion(self):
        path = e.endpoint("repository")
        for sequence, success in (
            ([TimeoutError(), e.Response(503, (), b"{}"), {"id": c.REPOSITORY_ID}], True),
            ([e.Response(500, (), b"{}")] * 3, False),
            ([TimeoutError()] * 3, False),
        ):
            clock = FakeClock()
            client, transport = reader({path: list(sequence)}, clock)
            if success:
                self.assertEqual(client.read("repository")[0]["id"], c.REPOSITORY_ID)
            else:
                self.assert_error(c.Result.API_ERROR, lambda: client.read("repository"))
            self.assertEqual(clock.delays, [1, 3])
            self.assertEqual(len(transport.calls), 3)

    def test_S08_retry_after_and_nonretry_statuses(self):
        path = e.endpoint("repository")
        for delay, expected_calls in (("30", 2), ("31", 1), ("not-a-duration", 1)):
            clock = FakeClock()
            client, transport = reader({path: [e.Response(503, (("Retry-After", delay),), b"{}"),
                                                {"id": c.REPOSITORY_ID}]}, clock)
            if expected_calls == 2:
                client.read("repository")
                self.assertEqual(clock.delays, [30])
            else:
                self.assert_error(c.Result.API_ERROR, lambda: client.read("repository"))
                self.assertEqual(clock.delays, [])
            self.assertEqual(len(transport.calls), expected_calls)
        clock = FakeClock()
        client, transport = reader({path: e.Response(503, (("Retry-After", "30"),), b"{}")}, clock)
        clock.value += timedelta(seconds=280)
        self.assert_error(c.Result.API_ERROR, lambda: client.read("repository"))
        self.assertEqual(clock.delays, [])
        for status in (400, 401, 403, 404, 422):
            client, transport = reader({path: e.Response(status, (), b"{}")})
            self.assert_error(c.Result.STOP_MISSING_EVIDENCE, lambda: client.read("repository"))
            self.assertEqual(len(transport.calls), 1)

    def test_S09_authenticated_no_op_precedes_unneeded_failures(self):
        request, snapshot = fixture(no_op=c.DESTINATIONS_A)
        snapshot = replace(snapshot, checks=(), rules=tuple(replace(rule, require_pr=True, compatible=False)
                                                            for rule in snapshot.rules))
        report = evaluate(request, snapshot)
        self.assertEqual(report.primary_result, c.Result.NO_OP)
        self.assertEqual(report.operation_authorization, c.Authorization.NOT_EVALUATED_NO_MUTATION)
        self.assertEqual(report.execution_admission, c.Admission.NO_OP)
        for row in report.destinations:
            self.assertEqual(row.check_qualification.state, c.Predicate.NOT_EVALUATED_NO_MUTATION)
            self.assertTrue(row.observations)
        self.assert_observation(report)

    def test_S09_equal_supplied_strings_cannot_hide_invalid_authority_or_staleness(self):
        request, snapshot = fixture(no_op=c.DESTINATIONS_A)
        for changed, expected in (
            (replace(snapshot, binding=None), c.Result.STOP_MISSING_EVIDENCE),
            (replace(snapshot, source=replace(snapshot.source, commit_oid="a" * 40)), c.Result.STOP_STALE_OID),
            (replace(snapshot, source_acceptance=replace(snapshot.source_acceptance,
                verdict=c.failed(c.Result.STOP_AUTHORITY_CONFLICT, "wrong author"))), c.Result.STOP_AUTHORITY_CONFLICT),
        ):
            report = evaluate(request, changed)
            self.assertEqual(report.primary_result, expected)
            self.assertNotEqual(report.execution_admission, c.Admission.NO_OP)

    def test_S10_complete_ordered_reasons_independent_of_delivery_order(self):
        request, snapshot = fixture()
        failures = tuple(c.ReadFailure(result, result.value, "synthetic-endpoint") for result in c.FAILURE_ORDER
                         if result != c.Result.STOP_AUTHORIZATION_MISSING)
        first = evaluate(request, replace(snapshot, failures=failures))
        second = evaluate(request, replace(snapshot, failures=tuple(reversed(failures))))
        self.assertEqual(first.primary_result, c.Result.STOP_INVALID_INPUT)
        self.assertEqual(tuple(item.code for item in first.reasons), tuple(
            code for code in c.FAILURE_ORDER if code != c.Result.STOP_AUTHORIZATION_MISSING))
        self.assertEqual(c.serialize_report(first), c.serialize_report(second))
        self.assertEqual(tuple(row.destination for row in first.destinations),
                         tuple("refs/heads/" + target for target in c.DESTINATIONS_A))
        self.assert_observation(first)

    def test_S11_technical_protection_permission_and_authorization_stay_separate(self):
        request, snapshot = fixture()
        changed = replace(snapshot, rules=tuple(replace(rule, require_pr=True, compatible=False)
                                                for rule in snapshot.rules),
            binding=replace(snapshot.binding, future_permission_boundary=c.failed(
                c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "writer boundary unavailable")))
        report = evaluate(request, changed)
        self.assertEqual(report.technical_result, c.Result.ELIGIBLE)
        self.assertEqual(report.primary_result, c.Result.STOP_PROTECTION_CONFLICT)
        self.assertEqual(report.operation_authorization, c.Authorization.NOT_REQUESTED)
        self.assertEqual(report.execution_admission, c.Admission.NOT_REQUESTED)
        self.assertIn(c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, [reason.code for reason in report.reasons])
        self.assertNotIn(c.Result.STOP_AUTHORIZATION_MISSING, [reason.code for reason in report.reasons])
        self.assert_observation(report)


    def test_S12_raw_serialization_sealing_and_exclusive_persistence(self):
        request, snapshot = fixture()
        report = evaluate(request, snapshot)
        raw = c.serialize_report(report)
        self.assertEqual(raw, c.canonical(c.strict_json(raw, maximum=64 * 1024 * 1024)))
        self.assertEqual(raw, c.serialize_report(evaluate(request, snapshot)))
        self.assertTrue(raw.endswith(b"\n"))
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        changed = c.serialize_report(replace(report, unknowns=("one changed observation",)))
        self.assertNotEqual(c.seal_report(raw), c.seal_report(changed))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = create_store(root, request)
            sealed = sealed_fixture(request, snapshot)
            self.assertEqual(store.append(sealed), sealed)
            before = {path.name: path.read_bytes() for path in root.iterdir()}
            self.assert_error(c.Result.STOP_MISSING_EVIDENCE, lambda: store.append(sealed))
            self.assertEqual(before, {path.name: path.read_bytes() for path in root.iterdir()})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assert_error(c.Result.STOP_MISSING_EVIDENCE,
                lambda: e.ObservationReportStore(root, request.controller_acceptance.release.configuration_sha256))
            store = create_store(root, request)
            with mock.patch.object(store, "_create", side_effect=OSError("secret diagnostic")):
                self.assert_error(c.Result.STOP_MISSING_EVIDENCE, lambda: store.append(sealed_fixture(request, snapshot)))

    def test_S12_same_length_single_byte_change_has_distinct_raw_digest(self):
        request, snapshot = fixture()
        original_report = replace(evaluate(request, snapshot), unknowns=("single-byte-A",))
        modified_report = replace(original_report, unknowns=("single-byte-B",))
        original_bytes = c.serialize_report(original_report)
        modified_bytes = c.serialize_report(modified_report)
        self.assertEqual(json.loads(original_bytes), c.document(original_report))
        self.assertEqual(json.loads(modified_bytes), c.document(modified_report))
        self.assertEqual(original_bytes.count(b'"single-byte-A"'), 1)
        self.assertEqual(original_bytes.replace(b'"single-byte-A"', b'"single-byte-B"', 1),
                         modified_bytes)
        self.assertTrue(original_bytes.endswith(b"\n"))
        self.assertTrue(modified_bytes.endswith(b"\n"))
        self.assertEqual(len(original_bytes), len(modified_bytes))
        self.assertNotEqual(original_bytes, modified_bytes)
        self.assertEqual(sum(left != right for left, right in zip(original_bytes, modified_bytes)), 1)
        original_identity = c.seal_report(original_bytes)
        modified_identity = c.seal_report(modified_bytes)
        self.assertEqual(original_identity.utf8_bytes, len(original_bytes))
        self.assertEqual(modified_identity.utf8_bytes, len(modified_bytes))
        self.assertEqual(original_identity.utf8_bytes, modified_identity.utf8_bytes)
        self.assertEqual(original_identity.sha256, hashlib.sha256(original_bytes).hexdigest())
        self.assertEqual(modified_identity.sha256, hashlib.sha256(modified_bytes).hexdigest())
        self.assertNotEqual(original_identity.sha256, modified_identity.sha256)
        self.assert_observation(original_report)
        self.assert_observation(modified_report)

    def test_S13_replay_returns_original_without_new_collection(self):
        request, snapshot = fixture()
        with tempfile.TemporaryDirectory() as directory:
            store = create_store(Path(directory), request)
            original = store.append(sealed_fixture(request, snapshot))
            client, transport = reader({})
            with mock.patch.object(e, "collect_observation", side_effect=AssertionError("replay collected evidence")):
                replay = e.observe(request, snapshot.binding, client, client.clock, store, evaluate)
            self.assertEqual(replay.report_bytes, original.report_bytes)
            self.assertEqual(transport.calls, [])
            altered = replace(request, candidate_sha="a" * 40)
            self.assert_error(c.Result.STOP_AUTHORITY_CONFLICT,
                lambda: e.observe(altered, snapshot.binding, client, client.clock, store, evaluate))

    def test_S13_lost_torn_corrupt_records_fail_closed(self):
        request, snapshot = fixture()
        for mutation in ("claim-missing", "report-missing", "report-corrupt", "claim-corrupt"):
            with tempfile.TemporaryDirectory() as directory:
                store = create_store(Path(directory), request)
                store.append(sealed_fixture(request, snapshot))
                claim, report = store._paths(request.transaction_id, request.request_id)
                target = claim if mutation.startswith("claim") else report
                if mutation.endswith("missing"):
                    target.unlink()
                else:
                    target.write_bytes(b"corrupted")
                self.assert_error(c.Result.STOP_MISSING_EVIDENCE,
                    lambda: store.lookup(request.transaction_id, request.request_id))

    def test_S14_transport_rejects_remote_mutations_arbitrary_queries_and_redirects(self):
        client, transport = reader({})
        for method in ("POST", "PATCH", "PUT", "DELETE", "GET"):
            for url in ("https://attacker.invalid/read", "https://api.github.com/graphql",
                        "https://api.github.com" + e.PREFIX + "/git/refs/heads/main"):
                self.assert_error(c.Result.STOP_INVALID_INPUT,
                    lambda: client.request(method, url, b'{"query":"mutation { updateRefs }"}'))
        for resource, args in (("graphql", ()), ("unknown", ()), ("ref", ("main; arbitrary-command",)),
                               ("blob", ("https://attacker.invalid",))):
            self.assert_error(c.Result.STOP_INVALID_INPUT, lambda: client.read(resource, *args))
        self.assertEqual(transport.calls, [])
        redirected, spy = reader({e.endpoint("repository"): e.Response(
            302, (("Location", "https://attacker.invalid"),), b"")})
        self.assert_error(c.Result.STOP_MISSING_EVIDENCE, lambda: redirected.read("repository"))
        self.assertEqual(len(spy.calls), 1)
        for path in (ROOT / "developer/branch_governance").glob("*.py"):
            tree = ast.parse(path.read_bytes())
            imports = {item.name for node in ast.walk(tree) if isinstance(node, ast.Import) for item in node.names}
            self.assertNotIn("subprocess", imports)
            forbidden = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec")]
            self.assertEqual(forbidden, [])

    def test_S14_pagination_cannot_escape_host_or_skip_pages(self):
        for next_url in ("https://attacker.invalid/page", "https://api.github.com" + e.endpoint("pulls", page=3)):
            client, _ = reader({e.endpoint("pulls", page=1): e.Response(
                200, (("Link", '<' + next_url + '>; rel="next"'),), c.canonical([{"id": 1}]))})
            self.assert_error(c.Result.STOP_MISSING_EVIDENCE, lambda: client.collection("pulls"))

    def test_S15_complete_repository_inherited_and_legacy_union(self):
        destination = "docs/master"
        rulesets = [
            {"id": 1, "target": "branch", "source_type": "Repository", "enforcement": "active",
             "conditions": {"ref_name": {"include": ["refs/heads/docs/master"], "exclude": []}},
             "rules": [{"type": "required_status_checks", "parameters": {
                 "strict_required_status_checks_policy": True,
                 "required_status_checks": [{"context": "Final result", "integration_id": 15368}]}},
                       {"type": "pull_request", "parameters": {"allowed_merge_methods": ["merge"]}}],
             "bypass_actors": [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}],
             "current_user_can_bypass": "never"},
            {"id": 2, "target": "branch", "source_type": "Organization", "enforcement": "active",
             "conditions": {"ref_name": {"include": ["~ALL"], "exclude": []}},
             "rules": [{"type": "non_fast_forward"}], "bypass_actors": [], "current_user_can_bypass": "never"},
        ]
        active = [{"type": rule["type"], "ruleset_id": row["id"], "parameters": rule.get("parameters", {})}
                  for row in rulesets for rule in row["rules"]]
        legacy = {"required_status_checks": {"strict": True, "contexts": ["GitGuardian Security Checks"],
                  "checks": [{"context": "GitGuardian Security Checks", "app_id": 46505}]},
                  "required_pull_request_reviews": None, "lock_branch": {"enabled": False}, "restrictions": None}
        routes = {e.endpoint("repository"): {"id": c.REPOSITORY_ID, "default_branch": "main"},
                  e.endpoint("rulesets", page=1): e.Response(200, (), c.canonical([{"id": 1}, {"id": 2}])),
                  e.endpoint("ruleset", 1): rulesets[0], e.endpoint("ruleset", 2): rulesets[1],
                  e.endpoint("branch", destination): {"name": destination, "protected": True},
                  e.endpoint("protection", destination): legacy,
                  e.endpoint("branch_rules", destination, page=1): e.Response(200, (), c.canonical(active))}
        client, _ = reader(routes)
        payload = e._rules_payload(destination, client)
        config = {"administration_evidence": None, "accepted_rule_digests": [
            {"destination": destination, "sha256": c.digest_bytes(c.canonical(payload))}]}
        client, spy = reader(routes)
        rules, _ = e._read_rules(destination, config, client)
        self.assertEqual({rule.source for rule in rules}, {"Repository", "Organization", "LEGACY_BRANCH_PROTECTION"})
        self.assertTrue(any(rule.require_pr for rule in rules))
        self.assertEqual({check.app_id for rule in rules for check in rule.checks}, {15368, 46505})
        self.assertTrue(all(method == "GET" for method, _, _ in client.trace))
        bad = {**routes, e.endpoint("ruleset", 2): e.Response(403, (), b"{}")}
        client, _ = reader(bad)
        self.assert_error(c.Result.STOP_MISSING_EVIDENCE, lambda: e._read_rules(destination, config, client))
        changed_config = {**config, "accepted_rule_digests": [{"destination": destination, "sha256": "f" * 64}]}
        client, _ = reader(routes)
        self.assert_error(c.Result.STOP_STALE_OID, lambda: e._read_rules(destination, changed_config, client))

    def test_S15_external_administration_requires_current_complete_read_only_provenance(self):
        request, _ = fixture()
        raw = c.canonical({"repository_id": c.REPOSITORY_ID, "observed_at": c.timestamp(NOW),
            "complete": True, "reader_read_only": True, "destinations": [{
                "destination": "docs/master", "rulesets": [], "legacy": None, "branch_rules": [],
                "branch": {"name": "docs/master", "protected": False}, "default_branch": "main"}]})
        ref = c.ContentRef(c.REPOSITORY_ID, CANDIDATE, "evidence.json", c.git_blob(raw), len(raw), c.digest_bytes(raw))
        config = {"administration_evidence": {"authority": c.document(authority()),
                                               "content": c.document(ref)}}
        client, _ = reader({})
        fact = c.EvidenceObject(ref.identity, "GIT_BLOB", c.REPOSITORY_ID, raw, NOW, True, "authenticated", "evidence.json")
        with mock.patch.object(e, "_accepted", return_value=c.AuthorityFact(authority(), c.passed("accepted"))), \
                mock.patch.object(e, "authenticate_content", return_value=fact):
            self.assertEqual(e._administration_snapshot(config, client, "docs/master")["rulesets"], [])
            client.clock.value += timedelta(seconds=301)
            self.assert_error(c.Result.STOP_MISSING_EVIDENCE,
                              lambda: e._administration_snapshot(config, client, "docs/master"))
        config["administration_evidence"]["authority"]["author_user_id"] = 123
        with mock.patch.object(e, "_accepted", side_effect=c.DecisionError(
                c.Result.STOP_AUTHORITY_CONFLICT, "wrong authority")):
            self.assert_error(c.Result.STOP_AUTHORITY_CONFLICT,
                              lambda: e._administration_snapshot(config, client, "docs/master"))

    def test_S16_observer_capability_is_independent_of_future_writer_boundary(self):
        request, snapshot = fixture()
        no_writer = replace(snapshot.binding, future_permission_boundary=c.failed(
            c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "no future writer"))
        report = evaluate(request, replace(snapshot, binding=no_writer))
        self.assertEqual(report.technical_result, c.Result.ELIGIBLE)
        self.assertEqual(report.destinations[0].observer_capability.state, c.Predicate.PASS)
        self.assertEqual(report.primary_result, c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE)
        no_observer = replace(snapshot.binding, observer_capability=c.failed(
            c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "observer scope unproven"))
        client, spy = reader({})
        self.assert_error(c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE,
            lambda: e.collect_observation(request, no_observer, client, client.clock))
        self.assertEqual(spy.calls, [])
        elevated = replace(client.credential, permissions=(("contents", "write"),))
        self.assert_error(c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, lambda: e.ReadClient(elevated))
        admin = replace(client.credential, principal_id=c.MAINTAINER_ID)
        self.assert_error(c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, lambda: e.ReadClient(admin, FakeClock()))
        config = {"configuration": {"capability": {
            "token_sha256": client.credential.token_sha256, "repository_ids": [c.REPOSITORY_ID],
            "permissions": dict(client.credential.permissions), "expires_at": c.timestamp(NOW + timedelta(hours=1)),
            "principal_id": client.credential.principal_id, "issuance_authority": c.document(authority()),
            "no_bypass": True, "no_deploy_keys": True, "no_inherited_write": True}}}
        with mock.patch.dict(os.environ, {"GH_TOKEN": "ambient-privileged"}, clear=True):
            self.assert_error(c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE,
                              lambda: e.credential_from_context(config, FakeClock()))
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assert_error(c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE,
                              lambda: e.credential_from_context(config, FakeClock()))
        self.assert_error(c.Result.STOP_AUTHORITY_CONFLICT,
            lambda: e._local_release({"configuration": {"unaccepted": True}}, request))

    def test_S17_exact_candidate_inventory_and_rejections(self):
        h = importlib.import_module("developer.tests.ci.test_ci_foundation")
        env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
        raw = subprocess.run(["git", "-c", "core.quotePath=false", "ls-tree", "-r", "-z", BASE_COMMIT],
                             cwd=ROOT, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        objects = {}
        for entry in raw.rstrip(b"\0").split(b"\0"):
            metadata, path = entry.split(b"\t", 1)
            objects[path.decode()] = tuple(metadata.decode().split())
        self.assertEqual(len(objects), 920)
        for path, identity in h._R2_BG_CONTENT.items():
            objects[path] = (identity["mode"], identity["type"], identity["gitBlob"])
        paths = tuple(sorted(objects))
        self.assertIs(h._r2_profile_for_paths(paths), h._R2_BG_PROFILE)
        h._r2_validate_git_object_authority(h._R2_BG_PROFILE, objects)
        self.assertEqual(len(paths), 927)
        self.assertEqual(h._r2_inventory_identity(paths)[1:],
            (41147, "108e2fc40562a3d98174b6260bb1b012e98c4dd2cda121ed36515b7bfa4d2050", 669))
        contents = {path: (ROOT / path).read_bytes().replace(b"\r\n", b"\n") for path in h._R2_BG_PATHS}
        h._r2_validate_bg_content(contents)
        for path in h._R2_BG_PATHS:
            for mutation in ("missing", "wrong-blob", "wrong-mode", "wrong-content"):
                with self.subTest(path=path, mutation=mutation):
                    if mutation == "wrong-content":
                        with self.assertRaises(AssertionError):
                            h._r2_validate_bg_content({**contents, path: contents[path] + b"x"})
                        continue
                    altered = dict(objects)
                    if mutation == "missing":
                        del altered[path]
                    elif mutation == "wrong-blob":
                        altered[path] = ("100644", "blob", "f" * 40)
                    else:
                        altered[path] = ("100755", "blob", altered[path][2])
                    with self.assertRaises(AssertionError):
                        h._r2_validate_git_object_authority(h._R2_BG_PROFILE, altered)
        for path in ("README.md", "developer/tests/ci/run_ci_foundation.py"):
            for replacement in (("100644", "blob", "f" * 40), ("100755", "blob", objects[path][2])):
                with self.assertRaises(AssertionError):
                    h._r2_validate_git_object_authority(h._R2_BG_PROFILE, {**objects, path: replacement})
        with self.assertRaises(AssertionError):
            h._r2_profile_for_paths(tuple(sorted((*paths, "ninth-file.py"))))
        with self.assertRaises(AssertionError):
            h._r2_validate_git_object_authority(h._R2_RUNTIME_PROFILE, objects)
        runtime_paths, runtime_objects = h._r2_bg_runtime_counterpart(paths, objects)
        self.assertEqual(set(paths) - set(runtime_paths), set(h._R2_BG_PATHS))
        h._r2_validate_git_object_authority(h._R2_RUNTIME_PROFILE, runtime_objects)
        self.assertEqual(h._r2_counterpart_inventories(paths), h._r2_counterpart_inventories(runtime_paths))

    def test_S18_dispatch_missing_empty_import_failure_failure_and_skip(self):
        h = importlib.import_module("developer.tests.ci.test_ci_foundation")
        self.assertEqual(tuple(name for name, _ in h._BG_MODULES), (
            "developer.tests.ci.test_bg_eligibility_core", "developer.tests.ci.test_bg_main_to_domain",
            "developer.tests.ci.test_bg_dev_to_preview"))
        for disposition in ("pass", "empty", "import-error", "failure", "skip", "missing-group"):
            with self.subTest(disposition=disposition):
                calls = []
                def load(name):
                    calls.append(name)
                    if disposition == "import-error" and len(calls) == 1:
                        raise ImportError("synthetic missing module")
                    groups = dict(h._BG_MODULES)[name]
                    module = types.ModuleType(name)
                    methods = {"__module__": name}
                    for group in groups:
                        def test(case, group=group):
                            if disposition == "skip":
                                case.skipTest("unexpected required-case skip")
                            if disposition == "failure":
                                case.fail("synthetic failing test")
                            case.assertIn(group, groups)
                        methods["test_" + group + "_fixture"] = test
                    if disposition == "empty":
                        methods = {"__module__": name}
                    if disposition == "missing-group":
                        methods.pop("test_" + groups[0] + "_fixture")
                    module.DispatchFixture = type("DispatchFixture", (unittest.TestCase,), methods)
                    return module
                output = io.StringIO()
                with mock.patch("importlib.import_module", side_effect=load):
                    status = h._run_bg_supplementary(stream=output)
                self.assertEqual(status, 0 if disposition == "pass" else 1)
                self.assertEqual(set(calls), {name for name, _ in h._BG_MODULES})
                self.assertIn("BG_TEST_ACCOUNTING", output.getvalue())
                records = [line.split() for line in output.getvalue().splitlines() if line.strip()]
                namespaces = [tokens[0] for tokens in records]
                self.assertNotIn("TEST_INVENTORY", namespaces)
                self.assertNotIn("TEST_ACCOUNTING", namespaces)
                inventories = [tokens for tokens in records if tokens[0] == "BG_TEST_INVENTORY"
                               and len(tokens) > 1 and tokens[1].startswith("TOTAL_DISCOVERED_IDS=")]
                self.assertEqual(len(inventories), 1)
                accounting = [dict(token.split("=", 1) for token in tokens[1:])
                              for tokens in records if tokens[0] == "BG_TEST_ACCOUNTING"]
                self.assertEqual(len(accounting), 1)
                self.assertEqual(accounting[0]["VERDICT"], "PASS" if disposition == "pass" else "BLOCKING")
                self.assertEqual(tuple(calls), tuple(name for name, _ in h._BG_MODULES))
                if disposition == "pass":
                    self.assertEqual((accounting[0]["DISCOVERED"], accounting[0]["EXECUTED"], accounting[0]["PASSED"]),
                                     ("36", "36", "36"))
                elif disposition == "failure":
                    self.assertEqual(accounting[0]["FAILED"], "36")
                elif disposition == "skip":
                    self.assertEqual(accounting[0]["SKIPPED"], "36")
                else:
                    self.assertGreater(int(accounting[0]["DISCOVERY_FAILURES"]), 0)

    def test_S18_reused_receipt_executes_all_three_actual_supplementary_suites(self):
        h = importlib.import_module("developer.tests.ci.test_ci_foundation")
        calls, executed = [], []
        def load(name):
            calls.append(name)
            module = types.ModuleType(name)
            methods = {"__module__": name}
            for group in dict(h._BG_MODULES)[name]:
                def test(case, group=group, module_name=name):
                    executed.append((module_name, group))
                    case.assertTrue(group)
                methods["test_" + group + "_fixture"] = test
            module.DispatchFixture = type("DispatchFixture", (unittest.TestCase,), methods)
            return module
        output = io.StringIO()
        with mock.patch.object(h, "run_with_receipt", return_value=0) as legacy, \
                mock.patch("importlib.import_module", side_effect=load), \
                mock.patch.object(sys, "stderr", output):
            status = h._foundation_entrypoint(["--reuse-receipt-dir", "receipt"])
        legacy.assert_called_once_with(["--reuse-receipt-dir", "receipt"])
        self.assertEqual(status, 0)
        self.assertEqual(tuple(calls), tuple(name for name, _ in h._BG_MODULES))
        self.assertEqual(len(executed), 36)
        self.assertEqual(set(executed), {(name, group) for name, groups in h._BG_MODULES for group in groups})
        records = [line.split() for line in output.getvalue().splitlines() if line.strip()]
        self.assertEqual(sum(tokens[0] == "BG_TEST_ACCOUNTING" for tokens in records), 1)
        self.assertNotIn("TEST_ACCOUNTING", [tokens[0] for tokens in records])

    def test_S18_legacy_receipt_reuse_still_dispatches_bg_and_propagates_failure(self):
        h = importlib.import_module("developer.tests.ci.test_ci_foundation")
        with mock.patch.object(h, "run_with_receipt", return_value=0) as legacy, \
                mock.patch.object(h, "_run_bg_supplementary", return_value=1) as bg:
            status = h._foundation_entrypoint(["--reuse-receipt-dir", "receipt"])
        self.assertEqual(status, 1)
        legacy.assert_called_once_with(["--reuse-receipt-dir", "receipt"])
        bg.assert_called_once()
        result = types.SimpleNamespace(result=types.SimpleNamespace(wasSuccessful=lambda: False))
        with mock.patch.object(h.unittest, "main", return_value=result), \
                mock.patch.object(h, "_run_bg_supplementary", return_value=0) as bg:
            self.assertEqual(h._foundation_entrypoint([]), 1)
        bg.assert_called_once()
        tree = ast.parse((ROOT / "developer/tests/ci/test_ci_foundation.py").read_bytes())
        for statement in tree.body:
            if isinstance(statement, (ast.Import, ast.ImportFrom)):
                self.assertNotIn("test_bg_", ast.unparse(statement))
        receipt = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                       and node.name == "run_with_receipt")
        self.assertIn("result.testsRun == 491", ast.unparse(receipt))



    def test_S03_context_authenticates_effective_release_and_manual_request(self):
        data = bootstrap_fixture()
        request, _, context, client, spy, _ = data
        with mock.patch.dict(os.environ, {e.TOKEN_ENV: client.credential.token}, clear=True), \
                mock.patch.object(e, "_local_release", return_value=ROOT):
            binding = e.authenticate_context(e.parse_context(c.canonical(context)), request, client)
        self.assertEqual(binding.acceptance.reference, request.controller_acceptance.authority)
        self.assertEqual(binding.requestor.reference, c.parse_authority(context["request_authority"]))
        self.assertEqual(binding.request_sha256, c.digest_bytes(c.canonical(c.request_document(request))))
        self.assertIsNone(c.request_document(request)["authorization"])
        self.assertEqual(sum(item.kind == "EFFECTIVE_AUTHORITY_RESOLUTION"
                             for item in binding.configuration_evidence), 2)
        for issue in (901, 902, 903):
            self.assertIn(e.endpoint("comments", issue, page=1), spy.calls)
        self.assertTrue(all(method == "GET" for method, _, _ in client.trace))

    def test_S03_preexisting_revocation_supersession_and_unresolved_readback(self):
        for role in ("controller", "request"):
            for key, value, expected in (("revoked", True, c.Result.STOP_AUTHORITY_CONFLICT),
                    ("superseded", True, c.Result.STOP_AUTHORITY_CONFLICT),
                    ("contradictory", True, c.Result.STOP_AUTHORITY_CONFLICT),
                    ("publication_readback", "PENDING", c.Result.STOP_MISSING_EVIDENCE),
                    ("status", "PENDING", c.Result.STOP_MISSING_EVIDENCE)):
                with self.subTest(role=role, change=key):
                    request, _, context, client, _, _ = bootstrap_fixture(role_changes={role: {key: value}})
                    with mock.patch.dict(os.environ, {e.TOKEN_ENV: client.credential.token}, clear=True), \
                            mock.patch.object(e, "_local_release", return_value=ROOT):
                        self.assert_error(expected, lambda: e.authenticate_context(context, request, client))
                    self.assertIsNone(c.request_document(request)["authorization"])
                    self.assertTrue(all(method == "GET" for method, _, _ in client.trace))

    def test_S03_later_authority_on_later_page_cannot_hide_behind_old_digest(self):
        for issue in (901, 902):
            for decision in ("REVOKED", "SUPERSEDED", "CONTRADICTORY"):
                with self.subTest(issue=issue, decision=decision):
                    request, _, context, client, spy, native = bootstrap_fixture()
                    for index in range(98):
                        native.add(10000 + issue * 100 + index, issue, "Retained preceding comment " + str(index))
                    native.add(20000 + issue * 100, issue, decision + " exact original authority before invocation")
                    spy.routes.update(native.routes())
                    with mock.patch.dict(os.environ, {e.TOKEN_ENV: client.credential.token}, clear=True), \
                            mock.patch.object(e, "_local_release", return_value=ROOT):
                        self.assert_error(c.Result.STOP_STALE_OID, lambda: e.authenticate_context(context, request, client))
                    self.assertIn(e.endpoint("comments", issue, page=2), spy.calls)
                    self.assertEqual(request.controller_acceptance.authority.comment_id_or_issue_body_id, 9101)
                    self.assertEqual(context["request_authority"]["comment_id_or_issue_body_id"], 9201)

    def test_S03_effective_authority_missing_edited_wrong_and_incomplete_evidence(self):
        for variant, expected in (("readback-missing", c.Result.STOP_MISSING_EVIDENCE),
                ("incomplete-count", c.Result.STOP_MISSING_EVIDENCE),
                ("wrong-author", c.Result.STOP_AUTHORITY_CONFLICT),
                ("wrong-association", c.Result.STOP_AUTHORITY_CONFLICT),
                ("edited-body", c.Result.STOP_AUTHORITY_CONFLICT)):
            with self.subTest(variant=variant):
                request, _, context, client, spy, native = bootstrap_fixture()
                if variant == "readback-missing":
                    spy.routes[e.endpoint("comment", 9102)] = e.Response(404, (), b"{}")
                elif variant == "incomplete-count":
                    spy.routes[e.endpoint("issue", 901)]["comments"] += 1
                else:
                    item = native.comments[901][0]
                    if variant == "wrong-author": item["user"]["id"] = 99
                    elif variant == "wrong-association": item["author_association"] = "NONE"
                    else: item["body"] += " edited"
                    spy.routes.update(native.routes())
                with mock.patch.dict(os.environ, {e.TOKEN_ENV: client.credential.token}, clear=True), \
                        mock.patch.object(e, "_local_release", return_value=ROOT):
                    self.assert_error(expected, lambda: e.authenticate_context(context, request, client))

    def test_S03_effective_authority_is_rechecked_before_final_sealing(self):
        data = bootstrap_fixture()
        request, _, _, client, spy, native = data
        initial = spy.routes[e.endpoint("comments", 902, page=1)]
        native.add(9203, 902, "REVOKED exact manual request during observation")
        changed = native.routes()[e.endpoint("comments", 902, page=1)]
        def after_authentication(client, transport):
            # Three authentication/inventory reads plus the initial state read;
            # final revalidation then sees the new record, with truthful counts.
            transport.routes[e.endpoint("comments", 902, page=1)] = [initial] * 4 + [changed] * 3
            transport.queues.add(e.endpoint("comments", 902, page=1))
            issue = transport.routes[e.endpoint("issue", 902)]
            transport.routes[e.endpoint("issue", 902)] = [e.Response(200, (), c.canonical({**issue, "comments": 2}))] * 3 + [e.Response(200, (), c.canonical({**issue, "comments": 3}))] * 3
            transport.queues.add(e.endpoint("issue", 902))
        observed = collect_bootstrap(data, before_collect=after_authentication)
        report = evaluate(request, observed)
        # A rejected final authentication leaves required reread evidence
        # unavailable; existing core precedence retains that primary STOP and
        # the precise stale-authority cause. No failed evidence is fabricated.
        self.assertEqual(report.primary_result, c.Result.STOP_MISSING_EVIDENCE)
        self.assertTrue(any(item.endpoint == "controller:final" and item.code == c.Result.STOP_STALE_OID
                            for item in observed.failures))
        self.assertEqual(report.request_id, request.request_id)
        self.assert_observation(report)

    def test_S15_legacy_locks_push_restrictions_and_missing_actor_evidence(self):
        request, snapshot = fixture()
        target = request.destinations[0]
        base = {"required_status_checks": None, "required_pull_request_reviews": None,
                "lock_branch": {"enabled": False}, "restrictions": None}
        variants = [("compatible", base, c.Result.ELIGIBLE),
            ("locked", {**base, "lock_branch": {"enabled": True}}, c.Result.STOP_PROTECTION_CONFLICT),
            ("deny-all", {**base, "restrictions": {"users": [], "teams": [], "apps": []}}, c.Result.STOP_PROTECTION_CONFLICT),
            ("unproved-writer", {**base, "restrictions": {"users": [{"id": 123456}], "teams": [], "apps": []}}, c.Result.STOP_MISSING_EVIDENCE),
            ("missing-actors", {**base, "restrictions": {"users": []}}, c.Result.STOP_MISSING_EVIDENCE),
            ("missing-lock", {key: value for key, value in base.items() if key != "lock_branch"}, c.Result.STOP_MISSING_EVIDENCE),
            ("missing-restrictions", {key: value for key, value in base.items() if key != "restrictions"}, c.Result.STOP_MISSING_EVIDENCE)]
        for name, legacy, expected in variants:
            with self.subTest(variant=name):
                routes = {e.endpoint("repository"): {"id": c.REPOSITORY_ID, "default_branch": "main"},
                    e.endpoint("rulesets", page=1): [], e.endpoint("branch_rules", target, page=1): [],
                    e.endpoint("branch", target): {"name": target, "protected": True},
                    e.endpoint("protection", target): legacy}
                client, spy = reader(routes)
                payload = e._rules_payload(target, client)
                config = {"administration_evidence": None, "accepted_rule_digests": [{"destination": target,
                          "sha256": c.digest_bytes(c.canonical(payload))}]}
                try:
                    rules, _ = e._read_rules(target, config, client)
                except c.DecisionError as exc:
                    self.assertEqual(expected, c.Result.STOP_MISSING_EVIDENCE)
                    self.assertEqual(exc.code, expected)
                else:
                    report = evaluate(request, replace(snapshot, rules=(*rules, *snapshot.rules[1:])))
                    self.assertEqual(report.destinations[0].primary_result, expected)
                    self.assertEqual(report.destinations[0].topology.state, c.Predicate.PASS)
                    self.assertEqual(report.destinations[0].technical_result, c.Result.ELIGIBLE)
                    self.assert_observation(report)
                self.assertIn(e.endpoint("protection", target), spy.calls)
                self.assertTrue(all(method == "GET" for method, _, _ in client.trace))


def synthetic_cli(test, module, event, snapshot_mutator=None):
    """Inject trusted fixtures at Python boundaries; the CLI has no trust flag."""
    request, snapshot = fixture(event)
    if snapshot_mutator:
        snapshot = snapshot_mutator(snapshot)
    client, transport = reader({})
    with tempfile.TemporaryDirectory() as directory:
        external = Path(directory)
        request_file, context_file = external / "request.json", external / "context.json"
        request_file.write_bytes(c.canonical(c.request_document(request)))
        context_file.write_bytes(b"{}")
        create_store(external, request)
        context = {"configuration": {"report_root": str(external)}}
        output = types.SimpleNamespace(buffer=io.BytesIO())
        argv = ["--request", str(request_file), "--context", str(context_file), "--report-dir", str(external)]
        with mock.patch.object(e, "parse_context", return_value=context), \
                mock.patch.object(e, "_local_release", return_value=ROOT), \
                mock.patch.object(e, "credential_from_context", return_value=client.credential), \
                mock.patch.object(e, "ReadClient", return_value=client), \
                mock.patch.object(e, "authenticate_context", return_value=snapshot.binding), \
                mock.patch.object(e, "collect_observation", return_value=snapshot) as collection, \
                mock.patch.object(sys, "stdout", output):
            status = module.main(argv)
            first = output.buffer.getvalue()
            output.buffer = io.BytesIO()
            repeated = module.main(argv)
            test.assertEqual(output.buffer.getvalue(), first)
            test.assertEqual(repeated, status)
            test.assertEqual(collection.call_count, 1)
        test.assertEqual(transport.calls, [])
        report = c.strict_json(first, maximum=64 * 1024 * 1024)
        test.assertFalse(report["request_sent"])
        return status, report


class ReaderIntegrationTest(ObservationAssertions, unittest.TestCase):
    def test_S03_git_raw_content_commit_path_and_blob_identity(self):
        raw = b"frozen evidence\n"
        ref = c.ContentRef(c.REPOSITORY_ID, CANDIDATE, "evidence.txt", c.git_blob(raw), len(raw), c.digest_bytes(raw))
        routes = {
            e.endpoint("commit", CANDIDATE): {"sha": CANDIDATE, "tree": {"sha": TREE}},
            e.endpoint("tree", TREE): {"sha": TREE, "truncated": False,
                                      "tree": [{"path": "evidence.txt", "type": "blob", "sha": ref.git_blob}]},
            e.endpoint("blob", ref.git_blob): {"sha": ref.git_blob, "encoding": "base64",
                                              "content": base64.b64encode(raw).decode()},
        }
        client, _ = reader(routes)
        self.assertEqual(e.authenticate_content(ref, client).raw, raw)
        for resource, mutation, expected in (
            ("tree", {"truncated": True}, c.Result.STOP_MISSING_EVIDENCE),
            ("blob", {"content": base64.b64encode(b"edited").decode()}, c.Result.STOP_AUTHORITY_CONFLICT),
        ):
            path = e.endpoint(resource, TREE if resource == "tree" else ref.git_blob)
            client, _ = reader({**routes, path: {**routes[path], **mutation}})
            self.assert_error(expected, lambda: e.authenticate_content(ref, client))

    def test_S06_authenticated_native_workflow_run_job_attempt_binding(self):
        request, snapshot = fixture()
        name = c.ACTIONS_CONTEXTS[0]
        url = "https://api.github.com/repos/" + c.REPOSITORY + "/check-runs/2000"
        native = {"id": 2000, "name": name, "app": {"id": 15368}, "head_sha": CANDIDATE,
                  "check_suite": {"id": 44}, "status": "completed", "conclusion": "success",
                  "url": url, "html_url": "https://github.com/" + c.REPOSITORY + "/runs/2000"}
        run = {"id": 123, "workflow_id": 328374776, "head_sha": CANDIDATE, "run_number": 3,
               "run_attempt": 2, "check_suite_id": 44, "event": "push", "repository": {"id": c.REPOSITORY_ID}}
        raw = b"accepted workflow"
        content = c.ContentRef(c.REPOSITORY_ID, CANDIDATE, ".github/workflows/ci.yml",
                              c.git_blob(raw), len(raw), c.digest_bytes(raw))
        claim = {"kind": "check", "native_id": 2000, "candidate_sha": CANDIDATE, "app_id": 15368,
                 "context": name, "authority": c.document(authority(1004)), "artifacts": [c.document(content)],
                 "workflow_content": c.document(content), "workflow_id": 328374776, "run_id": 123,
                 "run_attempt": 2, "event": "push", "legacy_app_provenance": None}
        routes = {
            e.endpoint("checks", CANDIDATE, page=1): {"total_count": 1, "check_runs": [native]},
            e.endpoint("statuses", CANDIDATE, page=1): [],
            e.endpoint("runs", CANDIDATE, page=1): {"total_count": 1, "workflow_runs": [run]},
            e.endpoint("run", 123): run, e.endpoint("attempt", 123, 2): run,
            e.endpoint("jobs", 123, 2, page=1): {"total_count": 1, "jobs": [{"id": 7000, "check_run_url": url}]},
            e.endpoint("workflow", 328374776): {"id": 328374776, "path": ".github/workflows/ci.yml", "state": "active"},
        }
        accepted = c.AuthorityFact(authority(1004), c.passed("independently accepted exact execution"))
        blob = c.EvidenceObject(content.identity, "GIT_BLOB", c.REPOSITORY_ID, raw, NOW, True,
                                "authenticated", content.path)
        for mutation, expected in (({}, c.Result.ELIGIBLE), ({"run_attempt": 1}, c.Result.STOP_REQUIRED_CHECK),
                                   ({"event": "pull_request"}, c.Result.STOP_REQUIRED_CHECK),
                                   ({"workflow_id": 12345}, c.Result.STOP_REQUIRED_CHECK)):
            client, spy = reader(routes)
            with mock.patch.object(e, "_accepted", return_value=accepted), \
                    mock.patch.object(e, "authenticate_content", return_value=blob):
                facts = e._read_checks(request, {"check_records": [{**claim, **mutation}]}, client)
            report = evaluate(request, replace(snapshot, checks=(*facts, *snapshot.checks[1:])))
            self.assertEqual(report.primary_result, expected)
            self.assertIn(e.endpoint("attempt", 123, 2), spy.calls)
            self.assertIn(e.endpoint("jobs", 123, 2, page=1), spy.calls)
            self.assertTrue(all(method == "GET" for method, _, _ in client.trace))
            self.assert_observation(report)

    def test_S04_collection_retains_partial_rows_and_final_source_drift(self):
        for partial in (True, False):
            data = bootstrap_fixture()
            request, snapshot, _, _, spy, _ = data
            counts = {}
            original = e._read_ref
            def ref_read(full_ref, client):
                counts[full_ref] = counts.get(full_ref, 0) + 1
                if partial and full_ref == "refs/heads/ui/master":
                    raise c.DecisionError(c.Result.API_ERROR, "one destination unavailable")
                fact = original(full_ref, client)
                if full_ref == request.source_ref and not partial and counts[full_ref] > 1:
                    return replace(fact, commit_oid="a" * 40)
                return fact
            observed = collect_bootstrap(data, ref_reader=ref_read)
            report = evaluate(request, observed)
            self.assertEqual(report.primary_result, c.Result.API_ERROR if partial else c.Result.STOP_STALE_OID)
            self.assertEqual(len(report.destinations), 4)
            if partial:
                self.assertEqual(report.destinations[0].technical_result, c.Result.ELIGIBLE)
                self.assertEqual(report.destinations[1].primary_result, c.Result.API_ERROR)
            self.assert_observation(report)

    def test_S15_observed_bypass_capability_is_not_read_only_confinement(self):
        request, snapshot = fixture()
        changed = replace(snapshot, rules=(replace(snapshot.rules[0], observer_can_bypass=True), *snapshot.rules[1:]))
        report = evaluate(request, changed)
        self.assertEqual(report.primary_result, c.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE)
        self.assertEqual(report.destinations[0].observer_capability.state, c.Predicate.FAIL)
        self.assertEqual(report.destinations[0].permission_boundary.state, c.Predicate.PASS)
        self.assert_observation(report)

    def test_S12_mutation_admission_cannot_be_sealed_or_replayed(self):
        request, snapshot = fixture()
        valid = c.strict_json(c.serialize_report(evaluate(request, snapshot)), maximum=64 * 1024 * 1024)
        for location in ("top", "row"):
            data = copy.deepcopy(valid)
            target = data if location == "top" else data["destinations"][0]
            target["execution_admission"] = "ADMITTED"
            self.assert_error(c.Result.STOP_INVALID_INPUT, lambda: c.seal_report(c.canonical(data)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
