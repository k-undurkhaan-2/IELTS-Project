"""Pure, immutable BG-07 v1 observation contracts and decision functions.

This module has no transport, subprocess, credential or ref-write operation.
Authority is supplied by the independently admitted evidence reader.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from typing import Any

REPOSITORY_ID = 1291380282
REPOSITORY = "k-undurkhaan-2/IELTS-Project"
CONTROLLER = "ieltmps.bg.eligibility.v1"
CONTRACT_SHA256 = "149e1a6f6ff224a7a7a8d596a7e7a3a5b215757015a34d75e504d077271dc295"
SCOPE_SHA256 = "addf829e4640c756a8e2adff2ff4139e1247a72dec9804b69dcda6a9daa25d86"
MAINTAINER_ID = 270059736
EVENT_A = "BG07_OBSERVE_A_V1"
EVENT_B = "BG07_OBSERVE_B_V1"
REQUEST_FIELDS = (
    "schema", "contract_version", "event", "transaction_id", "request_id",
    "repository_id", "controller_acceptance", "candidate_sha", "destinations",
    "before_oids", "source_acceptance", "evidence_refs", "authorization",
)
DESTINATIONS_A = ("docs/master", "ui/master", "ci/master", "security/server-security")
DESTINATIONS_B = ("deploy/preview",)
EXECUTABLE_PATHS = tuple("developer/branch_governance/" + name + ".py" for name in (
    "eligibility_core", "evidence_reader", "main_to_domain", "dev_to_preview"))
ENTRYPOINTS = ("developer.branch_governance.main_to_domain",
               "developer.branch_governance.dev_to_preview")
ACTIONS_CONTEXTS = (
    "Repository policy producer (untrusted evidence)",
    "Ubuntu canonical producer (untrusted evidence)",
    "Windows compatibility producer (untrusted evidence)",
    "Repository policy", "Ubuntu canonical validation",
    "Windows compatibility validation", "Final result",
)
C2 = (("Final result", 15368), ("GitGuardian Security Checks", 46505))
C8 = tuple((name, 15368) for name in ACTIONS_CONTEXTS) + (C2[1],)
MAX_REQUEST_BYTES = 65536
LIFETIME_SECONDS = 300
FINAL_REREAD_SECONDS = 30
IDENTIFIER = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z", re.ASCII)
OID = re.compile(r"(?!0{40}\Z)[0-9a-f]{40}\Z", re.ASCII)
DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class Result(StrEnum):
    STOP_INVALID_INPUT = "STOP_INVALID_INPUT"
    STOP_AUTHORITY_CONFLICT = "STOP_AUTHORITY_CONFLICT"
    API_ERROR = "API_ERROR"
    STOP_MISSING_EVIDENCE = "STOP_MISSING_EVIDENCE"
    STOP_STALE_OID = "STOP_STALE_OID"
    STOP_CONCURRENT_OPERATION = "STOP_CONCURRENT_OPERATION"
    STOP_DIVERGED_HISTORY = "STOP_DIVERGED_HISTORY"
    STOP_CONFLICTING_PR = "STOP_CONFLICTING_PR"
    STOP_BLOCKING_OBLIGATION = "STOP_BLOCKING_OBLIGATION"
    STOP_REQUIRED_CHECK = "STOP_REQUIRED_CHECK"
    STOP_PROTECTION_CONFLICT = "STOP_PROTECTION_CONFLICT"
    STOP_PERMISSION_BOUNDARY_UNAVAILABLE = "STOP_PERMISSION_BOUNDARY_UNAVAILABLE"
    STOP_EXACT_BEFORE_GUARANTEE_UNAVAILABLE = "STOP_EXACT_BEFORE_GUARANTEE_UNAVAILABLE"
    STOP_AUTHORIZATION_MISSING = "STOP_AUTHORIZATION_MISSING"
    ELIGIBLE = "ELIGIBLE"
    NO_OP = "NO_OP"


FAILURE_ORDER = tuple(value for value in Result if value not in (Result.ELIGIBLE, Result.NO_OP))


class Predicate(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_EVALUATED_NO_MUTATION = "NOT_EVALUATED_NO_MUTATION"


class Authorization(StrEnum):
    VALID = "VALID"
    INVALID = "INVALID"
    MISSING = "MISSING"
    NOT_REQUESTED = "NOT_REQUESTED"
    NOT_EVALUATED_NO_MUTATION = "NOT_EVALUATED_NO_MUTATION"


class Admission(StrEnum):
    ADMITTED = "ADMITTED"
    STOPPED = "STOPPED"
    NOT_REQUESTED = "NOT_REQUESTED"
    NO_OP = "NO_OP"


class ObligationClass(StrEnum):
    CURRENT_MANDATORY_PRECONDITION = "CURRENT_MANDATORY_PRECONDITION"
    LATER_STAGE_OBLIGATION = "LATER_STAGE_OBLIGATION"
    UNRESOLVED_AUTHORITY = "UNRESOLVED_AUTHORITY"


@dataclass(frozen=True)
class Reason:
    code: Result
    reason: str
    evidence_refs: tuple[str, ...] = ()


class DecisionError(ValueError):
    """A secret-free, serializable failure at a production interface."""
    def __init__(self, code: Result, reason: str, evidence_refs: tuple[str, ...] = ()):
        self.code, self.reason, self.evidence_refs = code, reason, evidence_refs
        super().__init__(reason)

    def as_reason(self) -> Reason:
        return Reason(self.code, self.reason, self.evidence_refs)


def invalid(reason: str) -> None:
    raise DecisionError(Result.STOP_INVALID_INPUT, reason)


def closed(value: Any, fields: tuple[str, ...] | set[str], label: str) -> dict:
    if type(value) is not dict or set(value) != set(fields):
        invalid(label + ": unexpected structure")
    return value


def integer(value: Any, label: str, *, minimum: int = 1) -> int:
    if type(value) is not int or not minimum <= value <= (2**63 - 1):
        invalid(label + ": invalid integer")
    return value


def string(value: Any, label: str, *, maximum: int = 8192) -> str:
    if type(value) is not str or not value or len(value.encode("utf-8", "strict")) > maximum:
        invalid(label + ": invalid string")
    if any(ord(char) < 32 and char not in "\n\t" for char in value):
        invalid(label + ": control character")
    return value


def identifier(value: Any, label: str) -> str:
    if type(value) is not str or not IDENTIFIER.fullmatch(value):
        invalid(label + ": invalid identifier")
    return value


def oid(value: Any, label: str = "OID") -> str:
    if type(value) is not str or not OID.fullmatch(value):
        invalid(label + ": invalid commit OID")
    return value


def sha256(value: Any, label: str = "digest") -> str:
    if type(value) is not str or not DIGEST.fullmatch(value):
        invalid(label + ": invalid SHA-256")
    return value


def utc(value: Any) -> datetime:
    if type(value) is not str or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value):
        invalid("time: UTC RFC3339 required")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        invalid("time: invalid UTC time")


def timestamp(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        invalid("clock: UTC required")
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def digest_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def _pairs(pairs: list[tuple[str, Any]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            invalid("JSON: duplicate key")
        result[key] = value
    return result


def strict_json(raw: bytes, *, maximum: int = MAX_REQUEST_BYTES) -> Any:
    if type(raw) is not bytes or not raw or len(raw) > maximum:
        invalid("JSON: byte limit")
    try:
        text = raw.decode("utf-8", "strict")
        if text.startswith("\ufeff"):
            invalid("JSON: BOM prohibited")
        value = json.loads(text, object_pairs_hook=_pairs,
                           parse_constant=lambda _: invalid("JSON: nonfinite number"),
                           parse_float=lambda _: invalid("JSON: noninteger number"))
        # Reject lone escaped surrogates, even in fields subsequently rejected.
        json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8", "strict")
        return value
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, DecisionError):
            raise
        invalid("JSON: malformed input")


def document(value: Any) -> Any:
    if isinstance(value, ObservationRequest):
        return {name: document(getattr(value, name)) for name in REQUEST_FIELDS}
    if dataclasses.is_dataclass(value):
        return {field.name: document(getattr(value, field.name))
                for field in dataclasses.fields(value)}
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, datetime):
        return timestamp(value)
    if isinstance(value, bytes):
        # Raw evidence is represented losslessly, without executable interpretation.
        import base64
        return {"encoding": "base64", "data": base64.b64encode(value).decode("ascii")}
    if isinstance(value, (tuple, list)):
        return [document(item) for item in value]
    if isinstance(value, dict):
        return {key: document(item) for key, item in value.items()}
    return value


def canonical(value: Any) -> bytes:
    try:
        return (json.dumps(document(value), sort_keys=True, ensure_ascii=False,
                           separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")
    except (ValueError, TypeError, UnicodeError, RecursionError):
        invalid("serialization: unsupported value")


@dataclass(frozen=True)
class AuthorityRef:
    repository_id: int
    issue_number: int
    comment_id_or_issue_body_id: int
    author_user_id: int
    published_at: str
    observed_at: str
    utf8_bytes: int
    sha256: str
    applicable_clause: str

    @property
    def identity(self) -> str:
        return f"issue:{self.issue_number}:object:{self.comment_id_or_issue_body_id}:{self.sha256}"


def parse_authority(value: Any) -> AuthorityRef:
    data = closed(value, tuple(field.name for field in dataclasses.fields(AuthorityRef)), "authority")
    for key in ("repository_id", "issue_number", "comment_id_or_issue_body_id",
                "author_user_id", "utf8_bytes"):
        integer(data[key], key)
    if data["repository_id"] != REPOSITORY_ID:
        invalid("authority: wrong repository")
    if utc(data["published_at"]) > utc(data["observed_at"]):
        invalid("authority: observation precedes publication")
    sha256(data["sha256"])
    string(data["applicable_clause"], "applicable_clause")
    return AuthorityRef(**data)


@dataclass(frozen=True)
class ExecutableIdentity:
    path: str
    git_blob: str
    utf8_bytes: int
    sha256: str


@dataclass(frozen=True)
class ControllerRelease:
    controller: str
    repository_id: int
    contract_sha256: str
    source_ref: str
    source_commit: str
    source_tree: str
    executables: tuple[ExecutableIdentity, ...]
    executable_manifest_sha256: str
    configuration_sha256: str
    python_sha256: str
    environment_sha256: str
    invocation_identity: str
    entrypoints: tuple[str, ...]
    allowed_events: tuple[str, ...]


def parse_release(value: Any) -> ControllerRelease:
    data = closed(value, tuple(field.name for field in dataclasses.fields(ControllerRelease)), "release")
    if (data["controller"] != CONTROLLER or type(data["repository_id"]) is not int
            or data["repository_id"] != REPOSITORY_ID
            or data["contract_sha256"] != CONTRACT_SHA256 or data["source_ref"] != "refs/heads/ci/master"):
        invalid("release: wrong authority binding")
    for key in ("source_commit", "source_tree"):
        oid(data[key], key)
    for key in ("executable_manifest_sha256", "configuration_sha256", "python_sha256",
                "environment_sha256"):
        sha256(data[key], key)
    identifier(data["invocation_identity"], "invocation_identity")
    if data["entrypoints"] != list(ENTRYPOINTS) or data["allowed_events"] != [EVENT_A, EVENT_B]:
        invalid("release: wrong entrypoints or events")
    entries = data["executables"]
    if type(entries) is not list or len(entries) != 4:
        invalid("release: executable set")
    files = []
    for path, entry in zip(EXECUTABLE_PATHS, entries):
        closed(entry, ("path", "git_blob", "utf8_bytes", "sha256"), "executable")
        if entry["path"] != path:
            invalid("release: executable order")
        oid(entry["git_blob"], "blob")
        integer(entry["utf8_bytes"], "utf8_bytes")
        sha256(entry["sha256"])
        files.append(ExecutableIdentity(**entry))
    if digest_bytes(canonical(files)) != data["executable_manifest_sha256"]:
        invalid("release: manifest identity")
    return ControllerRelease(**{**data, "executables": tuple(files),
                                "entrypoints": ENTRYPOINTS, "allowed_events": (EVENT_A, EVENT_B)})


@dataclass(frozen=True)
class ControllerAcceptance:
    authority: AuthorityRef
    release: ControllerRelease


@dataclass(frozen=True)
class SourceAcceptance:
    authority: AuthorityRef
    candidate_sha: str
    candidate_tree: str


@dataclass(frozen=True)
class ContentRef:
    repository_id: int
    commit_sha: str
    path: str
    git_blob: str
    utf8_bytes: int
    sha256: str

    @property
    def identity(self) -> str:
        return f"blob:{self.commit_sha}:{self.path}:{self.git_blob}:{self.sha256}"


def parse_content(value: Any) -> ContentRef:
    data = closed(value, tuple(field.name for field in dataclasses.fields(ContentRef)), "content")
    if type(data["repository_id"]) is not int or data["repository_id"] != REPOSITORY_ID:
        invalid("content: repository")
    for key in ("commit_sha", "git_blob"):
        oid(data[key])
    path = string(data["path"], "content path", maximum=1024)
    if (path.startswith(("/", "\\")) or "\\" in path or ":" in path
            or any(part in ("", ".", "..") for part in path.split("/"))):
        invalid("content: unsafe path")
    integer(data["utf8_bytes"], "content bytes", minimum=0)
    sha256(data["sha256"])
    return ContentRef(**data)


EvidenceRef = AuthorityRef | ContentRef


def parse_evidence_ref(value: Any) -> EvidenceRef:
    if type(value) is dict and "issue_number" in value:
        return parse_authority(value)
    return parse_content(value)


@dataclass(frozen=True)
class ObservationRequest:
    schema: str
    contract_version: str
    event: str
    transaction_id: str
    request_id: str
    repository_id: int
    controller_acceptance: ControllerAcceptance
    candidate_sha: str
    destinations: tuple[str, ...]
    before_oids: tuple[tuple[str, str], ...]
    source_acceptance: SourceAcceptance
    evidence_refs: tuple[EvidenceRef, ...]

    @property
    def authorization(self) -> None:
        return None

    @property
    def path(self) -> str:
        return "A" if self.event == EVENT_A else "B"

    @property
    def source_ref(self) -> str:
        return "refs/heads/main" if self.path == "A" else "refs/heads/dev/current-mainline"

    def before(self, destination: str) -> str:
        return dict(self.before_oids)[destination]


def request_document(request: ObservationRequest) -> dict:
    data = document(request)
    data["before_oids"] = dict(request.before_oids)
    return data


def parse_request(raw: bytes, expected_event: str) -> ObservationRequest:
    data = closed(strict_json(raw), REQUEST_FIELDS, "request")
    if expected_event not in (EVENT_A, EVENT_B) or data["event"] != expected_event:
        invalid("request: observation event required")
    if data["schema"] != "ieltmps.bg.request.v1" or data["contract_version"] != "v1":
        invalid("request: schema or version")
    if type(data["repository_id"]) is not int or data["repository_id"] != REPOSITORY_ID:
        invalid("request: repository")
    for key in ("transaction_id", "request_id"):
        identifier(data[key], key)
    candidate = oid(data["candidate_sha"])
    destinations = DESTINATIONS_A if expected_event == EVENT_A else DESTINATIONS_B
    if data["destinations"] != list(destinations):
        invalid("request: fixed destination ordering")
    closed(data["before_oids"], set(destinations), "before_oids")
    before = tuple((target, oid(data["before_oids"][target])) for target in destinations)
    if data["authorization"] is not None:
        invalid("request: observation authorization must be null")
    del data["authorization"]
    controller = closed(data["controller_acceptance"], ("authority", "release"), "controller_acceptance")
    controller = ControllerAcceptance(parse_authority(controller["authority"]),
                                      parse_release(controller["release"]))
    source = closed(data["source_acceptance"], ("authority", "candidate_sha", "candidate_tree"),
                    "source_acceptance")
    if oid(source["candidate_sha"]) != candidate:
        invalid("source_acceptance: candidate mismatch")
    source = SourceAcceptance(parse_authority(source["authority"]), candidate, oid(source["candidate_tree"]))
    refs = data["evidence_refs"]
    if type(refs) is not list or len(refs) > 128:
        invalid("request: evidence list bound")
    refs = tuple(parse_evidence_ref(item) for item in refs)
    if len({item.identity for item in refs}) != len(refs):
        invalid("request: duplicate evidence reference")
    return ObservationRequest(**{**data, "controller_acceptance": controller,
                                 "source_acceptance": source, "destinations": destinations,
                                 "before_oids": before, "evidence_refs": refs})


@dataclass(frozen=True)
class Verdict:
    state: Predicate
    reason: str
    failures: tuple[Reason, ...] = ()


def passed(reason: str) -> Verdict:
    return Verdict(Predicate.PASS, reason)


def failed(code: Result, reason: str, evidence: tuple[str, ...] = (), *,
           unknown: bool = False) -> Verdict:
    return Verdict(Predicate.UNKNOWN if unknown else Predicate.FAIL, reason,
                   (Reason(code, reason, evidence),))


def not_applicable(reason: str) -> Verdict:
    return Verdict(Predicate.NOT_APPLICABLE, reason)


@dataclass(frozen=True)
class EvidenceObject:
    identity: str
    kind: str
    repository_id: int
    raw: bytes
    observed_at: datetime
    complete: bool
    provenance: str
    native_association: str

    @property
    def sha256(self) -> str:
        return digest_bytes(self.raw)


@dataclass(frozen=True)
class ReadFailure:
    code: Result
    reason: str
    endpoint: str
    destination: str | None = None
    evidence_refs: tuple[str, ...] = ()

    def as_reason(self) -> Reason:
        return Reason(self.code, self.reason, self.evidence_refs)


@dataclass(frozen=True)
class RefFact:
    full_ref: str
    commit_oid: str
    tree_oid: str
    observed_at: datetime
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class CommitFact:
    oid: str
    parents: tuple[str, ...]
    complete: bool = True


@dataclass(frozen=True)
class AncestryFact:
    before_oid: str
    candidate_sha: str
    ancestor: bool | None
    complete: bool
    proof: str
    merge_base: str | None = None
    commits: tuple[CommitFact, ...] = ()
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuthorityFact:
    reference: AuthorityRef
    verdict: Verdict
    candidate_sha: str | None = None
    candidate_tree: str | None = None
    bindings_sha256: str | None = None
    artifact_identities: tuple[str, ...] = ()


@dataclass(frozen=True)
class CheckEvidence:
    repository_id: int
    candidate_sha: str
    app_integration_id: int
    check_context: str
    native_id: int
    native_url: str
    check_suite_id: int | None
    workflow_repository_id: int | None
    workflow_path: str | None
    workflow_id: int | None
    executing_commit: str | None
    executing_blob: str | None
    run_id: int | None
    run_attempt: int | None
    current_run_id: int | None
    current_run_attempt: int | None
    event: str
    status: str
    conclusion: str | None
    observation_time: datetime
    acceptance_authority: AuthorityRef | None
    engineering_accepted: bool
    native_satisfied: bool
    evidence_retained: bool
    legacy_status: bool = False
    provider_authenticated: bool = True
    superseded: bool = False
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class RequiredCheck:
    context: str
    app_id: int


@dataclass(frozen=True)
class RuleFact:
    destination: str
    ruleset_id: int | None
    source: str
    enforcement: str
    selectors: tuple[str, ...]
    excludes: tuple[str, ...]
    strict: bool
    checks: tuple[RequiredCheck, ...]
    require_pr: bool
    merge_methods: tuple[str, ...]
    bypass_actors: tuple[str, ...]
    observer_can_bypass: bool
    complete: bool
    compatible: bool | None
    identity: str


@dataclass(frozen=True)
class ObligationDisposition:
    obligation: str
    controlling_remote_issue: int
    controlling_scope_or_acceptance_clause: str
    affected_node_or_operation: str
    observed_unsatisfied_condition: str
    reason_required_before_that_node: str
    classification: ObligationClass


@dataclass(frozen=True)
class ObligationEvidence:
    disposition: ObligationDisposition
    satisfied: bool | None
    direct_applicability: bool
    authority: AuthorityFact | None


@dataclass(frozen=True)
class DependencyAcceptance:
    issue: int
    chain: tuple[AuthorityFact, ...]
    applicable: bool
    delivery_sha: str | None
    delivery_tree: str | None
    tested_sha: str | None
    tested_tree: str | None
    delivery_binding: AuthorityFact | None


@dataclass(frozen=True)
class ControllerBinding:
    release: ControllerRelease
    acceptance: AuthorityFact
    requestor: AuthorityFact
    observer_capability: Verdict
    future_permission_boundary: Verdict
    exact_before_mechanism: Verdict
    configuration_raw: bytes
    authenticated_at: datetime
    request_sha256: str
    configuration_evidence: tuple[EvidenceObject, ...] = ()


@dataclass(frozen=True)
class Revalidation:
    identity: str
    initial_sha256: str
    final_sha256: str | None
    observed_at: datetime | None
    destination: str | None = None


@dataclass(frozen=True)
class EvidenceSnapshot:
    binding: ControllerBinding | None
    started_at: datetime
    completed_at: datetime
    oldest_live_read: datetime
    expires_at: datetime
    source: RefFact | None
    destinations: tuple[tuple[str, RefFact | None], ...]
    source_acceptance: AuthorityFact | None
    ancestry: tuple[tuple[str, AncestryFact | None], ...]
    checks: tuple[CheckEvidence, ...]
    checks_complete: bool
    rules: tuple[RuleFact, ...]
    rules_complete: tuple[tuple[str, bool], ...]
    open_prs: tuple[tuple[str, tuple[int, ...] | None], ...]
    concurrent_operations: tuple[str, ...]
    obligations: tuple[ObligationEvidence, ...]
    dependencies: tuple[DependencyAcceptance, ...]
    revalidations: tuple[Revalidation, ...]
    after_refs: tuple[tuple[str, RefFact | None], ...]
    governing_digests: tuple[tuple[str, str], ...]
    evidence: tuple[EvidenceObject, ...]
    failures: tuple[ReadFailure, ...]
    unknowns: tuple[str, ...] = ()


@dataclass(frozen=True)
class PathPolicy:
    path: str
    event: str
    destinations: tuple[str, ...]
    required_checks: tuple[RequiredCheck, ...]
    divergence_classification: str


@dataclass(frozen=True)
class DestinationVerdicts:
    destination: str
    before_oid: str
    candidate_sha: str
    topology: Verdict
    check_qualification: Verdict
    protection_compatibility: Verdict
    source_acceptance: Verdict
    obligations: Verdict
    freshness: Verdict
    controller_trust: Verdict
    observer_capability: Verdict
    permission_boundary: Verdict
    exact_before_mechanism: Verdict
    activity: Verdict
    identity: Verdict
    failures: tuple[Reason, ...]
    no_op: bool
    policy_classification: str | None


@dataclass(frozen=True)
class CommonVerdicts:
    destinations: tuple[DestinationVerdicts, ...]


@dataclass(frozen=True)
class DestinationReport:
    destination: str
    before_oid: str
    planned_after_oid: str
    observed_after_oid: str | None
    observed_after_at: datetime | None
    after_unknown_reason: str | None
    topology: Verdict
    check_qualification: Verdict
    protection_compatibility: Verdict
    source_acceptance: Verdict
    obligations: Verdict
    freshness: Verdict
    controller_trust: Verdict
    observer_capability: Verdict
    permission_boundary: Verdict
    exact_before_mechanism: Verdict
    activity: Verdict
    identity: Verdict
    operation_authorization: Authorization
    execution_admission: Admission
    technical_result: Result
    primary_result: Result
    reasons: tuple[Reason, ...]
    observations: tuple[Reason, ...]
    policy_classification: str | None
    request_sent: bool = False
    transition: str = "NOT_ATTEMPTED"


@dataclass(frozen=True)
class ObservationReport:
    schema: str
    contract_version: str
    contract_sha256: str
    transaction_id: str
    request_id: str
    request_sha256: str
    controller: str
    controller_release: ControllerRelease
    repository_id: int
    authority_refs: tuple[AuthorityRef, ...]
    governing_digests: tuple[tuple[str, str], ...]
    path: str
    source_ref: str
    candidate_sha: str
    candidate_tree: str | None
    started_at: datetime
    completed_at: datetime
    oldest_live_read: datetime
    expires_at: datetime
    destinations: tuple[DestinationReport, ...]
    technical_result: Result
    primary_result: Result
    reasons: tuple[Reason, ...]
    operation_authorization: Authorization
    execution_admission: Admission
    lock_key: str
    lock_state: str
    request_sent: bool
    transition: str
    obligation_dispositions: tuple[ObligationDisposition, ...]
    evidence: tuple[EvidenceObject, ...]
    unknowns: tuple[str, ...]
    observed_source: RefFact | None
    observed_destination_refs: tuple[tuple[str, RefFact | None], ...]
    source_acceptance_evidence: AuthorityFact | None
    check_evidence: tuple[CheckEvidence, ...]
    protection_evidence: tuple[RuleFact, ...]
    ancestry_evidence: tuple[tuple[str, AncestryFact | None], ...]
    dependency_acceptances: tuple[DependencyAcceptance, ...]
    final_revalidations: tuple[Revalidation, ...]
    read_failures: tuple[ReadFailure, ...]
    configuration_raw: bytes | None
    request_authority: AuthorityFact | None
    report_identity: str = "EXTERNAL_SEALED_ENVELOPE"


@dataclass(frozen=True)
class ReportIdentity:
    utf8_bytes: int
    sha256: str


@dataclass(frozen=True)
class SealedReport:
    transaction_id: str
    request_id: str
    request_sha256: str
    report_bytes: bytes
    identity: ReportIdentity


def ordered_reasons(reasons: tuple[Reason, ...] | list[Reason]) -> tuple[Reason, ...]:
    unique = {(item.code, item.reason, item.evidence_refs): item for item in reasons}
    return tuple(sorted(unique.values(), key=lambda item: (
        FAILURE_ORDER.index(item.code), item.reason, item.evidence_refs)))


def combine(verdicts: tuple[Verdict, ...], success: str) -> Verdict:
    failures = ordered_reasons([item for value in verdicts for item in value.failures])
    if failures:
        state = Predicate.FAIL if any(value.state == Predicate.FAIL for value in verdicts) else Predicate.UNKNOWN
        return Verdict(state, failures[0].reason, failures)
    if any(value.state == Predicate.UNKNOWN for value in verdicts):
        return failed(Result.STOP_MISSING_EVIDENCE, "predicate evidence incomplete", unknown=True)
    return passed(success)


def evaluate_ancestry(fact: AncestryFact | None, before: str, candidate: str,
                      classification: str) -> Verdict:
    if fact is None or (fact.before_oid, fact.candidate_sha) != (before, candidate):
        return failed(Result.STOP_MISSING_EVIDENCE, "ancestry endpoints unavailable", unknown=True)
    ancestor = fact.ancestor
    if fact.proof == "COMPLETE_PARENT_GRAPH":
        graph = {item.oid: item for item in fact.commits}
        if len(graph) != len(fact.commits):
            return failed(Result.STOP_AUTHORITY_CONFLICT, "duplicate graph identities")
        visited: set[str] = set()
        frontier = [candidate]
        incomplete = False
        while frontier:
            current = frontier.pop()
            if current in visited:
                continue
            visited.add(current)
            node = graph.get(current)
            if node is None or not node.complete:
                incomplete = True
                continue
            frontier.extend(node.parents)
        if before in visited:
            ancestor = True
        elif incomplete or not fact.complete:
            ancestor = None
        else:
            # Negative proof also requires complete destination reachability.
            frontier, visited = [before], set()
            while frontier:
                current = frontier.pop()
                if current in visited:
                    continue
                visited.add(current)
                node = graph.get(current)
                if node is None or not node.complete:
                    incomplete = True
                    break
                frontier.extend(node.parents)
            ancestor = None if incomplete else False
    elif fact.proof == "AUTHORITATIVE_COMPARE":
        if not fact.complete or (ancestor is True and fact.merge_base != before):
            ancestor = None
    else:
        ancestor = None
    if ancestor is None:
        return failed(Result.STOP_MISSING_EVIDENCE, "incomplete ancestry proof",
                      fact.evidence_refs, unknown=True)
    if ancestor:
        return passed("complete ancestry proof")
    return failed(Result.STOP_DIVERGED_HISTORY, classification, fact.evidence_refs)


def evaluate_checks(request: ObservationRequest, snapshot: EvidenceSnapshot,
                    required: tuple[RequiredCheck, ...]) -> Verdict:
    if not snapshot.checks_complete:
        return failed(Result.STOP_MISSING_EVIDENCE, "check collection incomplete", unknown=True)
    failures: list[Reason] = []
    selected: list[CheckEvidence] = []
    for requirement in sorted(set(required), key=lambda item: (item.context, item.app_id)):
        records = [item for item in snapshot.checks
                   if item.check_context == requirement.context and not item.superseded]
        matching = [item for item in records if item.app_integration_id == requirement.app_id]
        label = f"{requirement.context} / App {requirement.app_id}"
        if len(matching) != 1:
            failures.append(Reason(Result.STOP_REQUIRED_CHECK, "missing or ambiguous native check: " + label))
            continue
        item = matching[0]
        selected.append(item)
        valid = (item.repository_id == REPOSITORY_ID and item.candidate_sha == request.candidate_sha
                 and item.provider_authenticated and item.native_id > 0
                 and (item.native_url.startswith("https://github.com/" + REPOSITORY + "/")
                      or item.native_url.startswith("https://api.github.com/repos/" + REPOSITORY + "/statuses/"))
                 and item.status == "completed" and item.native_satisfied
                 and item.engineering_accepted and item.acceptance_authority is not None)
        if item.legacy_status:
            valid = valid and item.conclusion == "success"
        elif item.app_integration_id == 15368:
            valid = valid and (item.conclusion == "success"
                               and item.workflow_repository_id == REPOSITORY_ID
                               and item.workflow_path is not None and item.workflow_id is not None
                               and item.executing_commit is not None and item.executing_blob is not None
                               and item.run_id is not None and item.run_attempt is not None
                               and item.run_attempt > 0 and item.run_id == item.current_run_id
                               and item.run_attempt == item.current_run_attempt
                               and item.event in ("push", "pull_request", "pull_request_target", "workflow_dispatch"))
        else:
            valid = valid and (item.conclusion in ("success", "neutral", "skipped")
                               and item.workflow_repository_id is None and item.workflow_path is None
                               and item.workflow_id is None and item.executing_commit is None
                               and item.executing_blob is None and item.run_attempt is None
                               and item.run_id is None and item.check_suite_id is not None
                               and item.event == "NOT_APPLICABLE_EXTERNAL_APP")
        if not item.evidence_retained:
            failures.append(Reason(Result.STOP_MISSING_EVIDENCE, "required check artifact unavailable: " + label,
                                   item.evidence_refs))
        if not valid:
            failures.append(Reason(Result.STOP_REQUIRED_CHECK, "unqualified native or engineering evidence: " + label,
                                   item.evidence_refs))
    groups: dict[tuple[int | None, str | None], set[tuple[int | None, int | None]]] = {}
    for item in selected:
        if item.app_integration_id == 15368:
            groups.setdefault((item.workflow_id, item.workflow_path), set()).add((item.run_id, item.run_attempt))
    if any(len(attempts) != 1 for attempts in groups.values()):
        failures.append(Reason(Result.STOP_REQUIRED_CHECK, "mixed workflow runs or attempts"))
    failures = list(ordered_reasons(failures))
    return Verdict(Predicate.FAIL, failures[0].reason, tuple(failures)) if failures else passed(
        "native requirements and independently accepted engineering checks satisfied")


DEPENDENCY_CHAINS = (
    (64, (6059877592, 6168084148, 6168806858)),
    (79, (7346732262, 7349984074, 7350851154, 7351813195)),
)
OBLIGATION_KEYS = (
    "C64", "C79", "U02", "DOC-STATUS", "LISTENING-OPS", "PRODUCTION-APPROVAL",
    "ROLLBACK", "READING-APPLICABILITY", "MAIN-PROMOTION", "PREVIEW",
    "RELEASE-DEPLOYMENT", "BG-AUTOMATION", "REF-POLICY", "RETENTION/LOCAL-HISTORY",
)


def evaluate_obligations(request: ObservationRequest, snapshot: EvidenceSnapshot) -> Verdict:
    verdicts: list[Verdict] = []
    if request.path == "B":
        records = {item.issue: item for item in snapshot.dependencies}
        for issue, identifiers in DEPENDENCY_CHAINS:
            chain = records.get(issue)
            if chain is None or tuple(item.reference.comment_id_or_issue_body_id
                                      for item in chain.chain) != identifiers:
                verdicts.append(failed(Result.STOP_MISSING_EVIDENCE,
                                       f"independent Issue #{issue} acceptance chain missing", unknown=True))
                continue
            verdicts.extend(item.verdict for item in chain.chain)
            if not chain.applicable:
                verdicts.append(failed(Result.STOP_AUTHORITY_CONFLICT,
                                       f"Issue #{issue} acceptance is not applicable to the candidate"))
            if issue == 79:
                binding = chain.delivery_binding
                if (binding is None or chain.delivery_sha != request.candidate_sha
                        or chain.delivery_tree != request.source_acceptance.candidate_tree
                        or chain.tested_sha is None or chain.tested_tree is None):
                    verdicts.append(failed(Result.STOP_MISSING_EVIDENCE,
                                           "Issue #79 explicit tested-to-delivered binding missing", unknown=True))
                elif binding.verdict.state != Predicate.PASS:
                    verdicts.append(binding.verdict)
        keys = tuple(item.disposition.obligation for item in snapshot.obligations)
        if len(set(keys)) != len(keys) or not set(OBLIGATION_KEYS).issubset(keys):
            verdicts.append(failed(Result.STOP_MISSING_EVIDENCE,
                                   "effective fourteen-row obligation register incomplete", unknown=True))
    for item in snapshot.obligations:
        row = item.disposition
        if row.controlling_remote_issue in (119, 120):
            verdicts.append(failed(Result.STOP_AUTHORITY_CONFLICT,
                                   "cancelled Issue cannot supply active obligation authority"))
            continue
        if item.authority is None or item.authority.verdict.state != Predicate.PASS:
            if row.classification != ObligationClass.LATER_STAGE_OBLIGATION or item.direct_applicability:
                verdicts.append(item.authority.verdict if item.authority else failed(
                    Result.STOP_MISSING_EVIDENCE, "obligation authority missing: " + row.obligation, unknown=True))
            continue
        if row.classification == ObligationClass.LATER_STAGE_OBLIGATION:
            continue
        if not item.direct_applicability:
            if row.classification == ObligationClass.CURRENT_MANDATORY_PRECONDITION:
                verdicts.append(failed(Result.STOP_AUTHORITY_CONFLICT,
                                       "current dependency lacks direct Scope/AC: " + row.obligation))
            continue
        if row.classification == ObligationClass.UNRESOLVED_AUTHORITY or item.satisfied is None:
            verdicts.append(failed(Result.STOP_MISSING_EVIDENCE,
                                   "directly required obligation unresolved: " + row.obligation, unknown=True))
        elif not item.satisfied:
            verdicts.append(failed(Result.STOP_BLOCKING_OBLIGATION, row.obligation + ": "
                                   + row.observed_unsatisfied_condition, (item.authority.reference.identity,)))
    return combine(tuple(verdicts), "applicable integration obligations satisfied; later gates retained")


def _freshness(request: ObservationRequest, snapshot: EvidenceSnapshot, destination: str,
               *, identity_only: bool = False) -> Verdict:
    failures = []
    times = (snapshot.started_at, snapshot.completed_at, snapshot.oldest_live_read, snapshot.expires_at)
    if any(time.tzinfo is None or time.utcoffset() != timedelta(0) for time in times):
        return failed(Result.STOP_STALE_OID, "untrusted observation clock")
    if (snapshot.oldest_live_read > snapshot.started_at or snapshot.completed_at < snapshot.started_at
            or snapshot.expires_at != snapshot.oldest_live_read + timedelta(seconds=LIFETIME_SECONDS)
            or snapshot.completed_at > snapshot.expires_at):
        failures.append(Reason(Result.STOP_STALE_OID, "observation lifetime exceeded or inconsistent"))
    needed = {"source", "ref:" + destination, "authority", "controller", "capability"}
    if not identity_only:
        needed.update(("future_permission", "exact_before"))
    rereads = tuple(item for item in snapshot.revalidations if item.destination in (None, destination)
                    and (not identity_only or item.identity in needed))
    identities = {item.identity for item in rereads}
    if not needed.issubset(identities):
        failures.append(Reason(Result.STOP_MISSING_EVIDENCE, "required final identity reread unavailable"))
    for item in rereads:
        if item.final_sha256 is None or item.observed_at is None:
            failures.append(Reason(Result.STOP_MISSING_EVIDENCE, "final reread unavailable: " + item.identity))
        elif item.initial_sha256 != item.final_sha256:
            failures.append(Reason(Result.STOP_STALE_OID, "governing identity changed: " + item.identity))
        elif not 0 <= (snapshot.completed_at - item.observed_at).total_seconds() <= FINAL_REREAD_SECONDS:
            failures.append(Reason(Result.STOP_STALE_OID, "final reread outside thirty seconds: " + item.identity))
    return (Verdict(Predicate.UNKNOWN, "observation not fresh", ordered_reasons(failures))
            if failures else passed("five-minute lifetime and final reread satisfied"))


def evaluate_common(request: ObservationRequest, snapshot: EvidenceSnapshot,
                    policy: PathPolicy) -> CommonVerdicts:
    if (request.event, request.destinations, request.path) != (policy.event, policy.destinations, policy.path):
        invalid("path policy does not match request")
    # Also reject malformed typed requests constructed by non-CLI callers.
    parse_request(canonical(request_document(request)), policy.event)
    binding = snapshot.binding
    trust = (combine((binding.acceptance.verdict, binding.requestor.verdict), "controller and request authenticated")
             if binding else failed(Result.STOP_MISSING_EVIDENCE, "controller binding unavailable", unknown=True))
    observer = binding.observer_capability if binding else failed(
        Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "observer read-only capability unavailable", unknown=True)
    permission = binding.future_permission_boundary if binding else failed(
        Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "future writer confinement unavailable", unknown=True)
    mechanism = binding.exact_before_mechanism if binding else failed(
        Result.STOP_EXACT_BEFORE_GUARANTEE_UNAVAILABLE, "mechanism evidence unavailable", unknown=True)
    if binding and (binding.release != request.controller_acceptance.release
                    or binding.acceptance.reference != request.controller_acceptance.authority
                    or binding.request_sha256 != digest_bytes(canonical(request_document(request)))):
        trust = failed(Result.STOP_AUTHORITY_CONFLICT, "controller/request binding mismatch")
    acceptance = snapshot.source_acceptance
    source_acceptance = acceptance.verdict if acceptance else failed(
        Result.STOP_MISSING_EVIDENCE, "exact source acceptance unavailable", unknown=True)
    if acceptance and (acceptance.reference != request.source_acceptance.authority
                       or acceptance.candidate_sha != request.candidate_sha
                       or acceptance.candidate_tree != request.source_acceptance.candidate_tree):
        source_acceptance = failed(Result.STOP_AUTHORITY_CONFLICT, "source acceptance identity mismatch")
    if any(rule.observer_can_bypass for rule in snapshot.rules):
        observer = failed(Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE,
                          "observed bypass capability contradicts read-only observer confinement")
    obligations = evaluate_obligations(request, snapshot)
    rows = []
    for destination in policy.destinations:
        before = request.before(destination)
        fact = dict(snapshot.destinations).get(destination)
        source = snapshot.source
        if source is None or fact is None:
            identity = failed(Result.STOP_MISSING_EVIDENCE, "source or destination ref missing", unknown=True)
        elif (source.full_ref != request.source_ref or fact.full_ref != "refs/heads/" + destination):
            identity = failed(Result.STOP_AUTHORITY_CONFLICT, "ref association mismatch")
        elif (source.commit_oid != request.candidate_sha or fact.commit_oid != before
              or source.tree_oid != request.source_acceptance.candidate_tree):
            identity = failed(Result.STOP_STALE_OID, "supplied source/destination/tree differs from live identity")
        else:
            identity = passed("exact source, candidate tree and before OIDs authenticated")
        freshness = _freshness(request, snapshot, destination,
                               identity_only=before == request.candidate_sha and identity.state == Predicate.PASS)
        topology = evaluate_ancestry(dict(snapshot.ancestry).get(destination), before,
                                     request.candidate_sha, policy.divergence_classification)
        rules = tuple(item for item in snapshot.rules if item.destination in (destination, request.source_ref))
        complete = dict(snapshot.rules_complete).get(destination) is True
        required = policy.required_checks + tuple(check for rule in rules if rule.enforcement == "active"
                                                  for check in rule.checks)
        checks = evaluate_checks(request, snapshot, required)
        if not complete or not rules or any(not item.complete for item in rules):
            protection = failed(Result.STOP_MISSING_EVIDENCE, "complete protection union unavailable", unknown=True)
        elif any(item.enforcement != "active" or item.compatible is None for item in rules):
            protection = failed(Result.STOP_MISSING_EVIDENCE, "protection applicability is unproven", unknown=True)
        elif any(item.destination == destination and (item.require_pr or item.compatible is False)
                 for item in rules):
            protection = failed(Result.STOP_PROTECTION_CONFLICT,
                                "current protection cannot admit the exact non-force assignment")
        else:
            protection = passed("current applicable protection evidence is compatible")
        prs = dict(snapshot.open_prs).get(destination)
        activity = not_applicable("no Path B PR activity predicate")
        if policy.path == "A":
            if prs is None:
                activity = failed(Result.STOP_MISSING_EVIDENCE, "complete open PR collection unavailable", unknown=True)
            elif prs:
                activity = failed(Result.STOP_CONFLICTING_PR, "open PR targets destination",
                                  tuple("pr:" + str(number) for number in sorted(prs)))
            else:
                activity = passed("no open target PR; unpublished local work is not inferred")
        if destination in snapshot.concurrent_operations:
            activity = combine((activity, failed(Result.STOP_CONCURRENT_OPERATION,
                                                 "known competing operation")), "activity clear")
        external = tuple(item.as_reason() for item in snapshot.failures
                         if item.destination in (None, destination))
        no_op = (before == request.candidate_sha
                 and all(value.state == Predicate.PASS for value in (
                     trust, observer, identity, freshness, source_acceptance))
                 and not any(item.code in (Result.STOP_INVALID_INPUT, Result.STOP_AUTHORITY_CONFLICT,
                                          Result.STOP_STALE_OID) for item in external))
        rows.append(DestinationVerdicts(destination, before, request.candidate_sha, topology, checks,
                                         protection, source_acceptance, obligations, freshness, trust,
                                         observer, permission, mechanism, activity, identity, external, no_op,
                                         policy.divergence_classification if any(
                                             item.code == Result.STOP_DIVERGED_HISTORY
                                             for item in topology.failures) else (
                                             "LONG_LIVED_NON_AUTHORITATIVE_CHANNEL" if policy.path == "B" else None)))
    return CommonVerdicts(tuple(rows))


def classify_destination(verdicts: DestinationVerdicts) -> DestinationReport:
    fields = ("topology", "check_qualification", "protection_compatibility", "source_acceptance",
              "obligations", "freshness", "controller_trust", "observer_capability",
              "permission_boundary", "exact_before_mechanism", "activity", "identity")
    values = {name: getattr(verdicts, name) for name in fields}
    reasons = ordered_reasons(list(verdicts.failures) + [
        reason for value in values.values() for reason in value.failures])
    technical_fields = ("topology", "check_qualification", "source_acceptance", "obligations",
                        "freshness", "controller_trust", "observer_capability", "activity", "identity")
    technical_reasons = ordered_reasons(list(verdicts.failures) + [
        reason for name in technical_fields for reason in values[name].failures])
    technical = technical_reasons[0].code if technical_reasons else Result.ELIGIBLE
    primary = reasons[0].code if reasons else Result.ELIGIBLE
    authorization, admission = Authorization.NOT_REQUESTED, Admission.NOT_REQUESTED
    observations: tuple[Reason, ...] = ()
    transition = "NOT_ATTEMPTED"
    if verdicts.no_op:
        technical = primary = Result.NO_OP
        observations, reasons = reasons, ()
        authorization, admission, transition = (Authorization.NOT_EVALUATED_NO_MUTATION,
                                               Admission.NO_OP, "NO_OP")
        for name in fields:
            if name not in ("freshness", "controller_trust", "observer_capability", "identity"):
                values[name] = Verdict(Predicate.NOT_EVALUATED_NO_MUTATION,
                                       "fresh authenticated identical refs; no mutation needed")
    return DestinationReport(
        destination="refs/heads/" + verdicts.destination, before_oid=verdicts.before_oid,
        planned_after_oid=verdicts.candidate_sha, observed_after_oid=None, observed_after_at=None,
        after_unknown_reason="final ref reread unavailable", **values,
        operation_authorization=authorization, execution_admission=admission,
        technical_result=technical, primary_result=primary, reasons=reasons, observations=observations,
        policy_classification=verdicts.policy_classification, transition=transition)


def classify_report(rows: tuple[DestinationReport, ...]) -> Result:
    if not rows:
        raise DecisionError(Result.STOP_MISSING_EVIDENCE, "report has no destinations")
    # Fixed caller order breaks identical failure ties; ordering never depends on read completion.
    failures = [(FAILURE_ORDER.index(row.primary_result), index, row.primary_result)
                for index, row in enumerate(rows) if row.primary_result in FAILURE_ORDER]
    if failures:
        return min(failures)[2]
    return Result.NO_OP if all(row.primary_result == Result.NO_OP for row in rows) else Result.ELIGIBLE


def make_report(request: ObservationRequest, snapshot: EvidenceSnapshot,
                policy: PathPolicy) -> ObservationReport:
    common = evaluate_common(request, snapshot, policy)
    rows = []
    for verdicts in common.destinations:
        row = classify_destination(verdicts)
        after = dict(snapshot.after_refs).get(verdicts.destination)
        if after:
            row = replace(row, observed_after_oid=after.commit_oid, observed_after_at=after.observed_at,
                          after_unknown_reason=None)
        rows.append(row)
    rows = tuple(rows)
    primary = classify_report(rows)
    technical_rows = tuple(replace(row, primary_result=row.technical_result) for row in rows)
    no_op = primary == Result.NO_OP
    return ObservationReport(
        "ieltmps.bg.result.v1", "v1", CONTRACT_SHA256, request.transaction_id, request.request_id,
        digest_bytes(canonical(request_document(request))), CONTROLLER, request.controller_acceptance.release,
        REPOSITORY_ID, (request.controller_acceptance.authority, request.source_acceptance.authority),
        tuple(sorted(snapshot.governing_digests)), request.path, request.source_ref, request.candidate_sha,
        (request.source_acceptance.candidate_tree if snapshot.source_acceptance
         and snapshot.source_acceptance.verdict.state == Predicate.PASS else None),
        snapshot.started_at, snapshot.completed_at,
        snapshot.oldest_live_read, snapshot.expires_at, rows, classify_report(technical_rows), primary,
        ordered_reasons([reason for row in rows for reason in row.reasons]),
        Authorization.NOT_EVALUATED_NO_MUTATION if no_op else Authorization.NOT_REQUESTED,
        Admission.NO_OP if no_op else Admission.NOT_REQUESTED,
        f"bg07:observe:{REPOSITORY_ID}:{request.path}:{request.request_id}",
        "NOT_APPLICABLE_READ_ONLY_OBSERVATION", False, "NO_OP" if no_op else "NOT_ATTEMPTED",
        tuple(item.disposition for item in snapshot.obligations),
        tuple(sorted(snapshot.evidence, key=lambda item: (item.identity, item.observed_at))),
        tuple(sorted(set(snapshot.unknowns))), snapshot.source, snapshot.destinations,
        snapshot.source_acceptance,
        tuple(sorted(snapshot.checks, key=lambda item: (item.check_context, item.app_integration_id, item.native_id))),
        tuple(sorted(snapshot.rules, key=lambda item: (item.destination, item.ruleset_id or 0, item.source))),
        snapshot.ancestry, tuple(sorted(snapshot.dependencies, key=lambda item: item.issue)),
        tuple(sorted(snapshot.revalidations, key=lambda item: (item.identity, item.destination or ""))),
        tuple(sorted(snapshot.failures, key=lambda item: (FAILURE_ORDER.index(item.code),
                                                         item.destination or "", item.endpoint, item.reason))),
        snapshot.binding.configuration_raw if snapshot.binding else None,
        snapshot.binding.requestor if snapshot.binding else None)


def serialize_report(report: ObservationReport) -> bytes:
    if (report.schema != "ieltmps.bg.result.v1" or report.request_sent is not False
            or report.execution_admission not in (Admission.NOT_REQUESTED, Admission.NO_OP)
            or report.transition not in ("NOT_ATTEMPTED", "NO_OP")):
        invalid("report: observation-only invariants")
    expected = DESTINATIONS_A if report.path == "A" else DESTINATIONS_B
    if tuple(row.destination for row in report.destinations) != tuple("refs/heads/" + name for name in expected):
        invalid("report: destination order")
    for row in report.destinations:
        if (row.request_sent is not False or row.execution_admission not in (Admission.NOT_REQUESTED, Admission.NO_OP)
                or row.operation_authorization not in (Authorization.NOT_REQUESTED,
                                                        Authorization.NOT_EVALUATED_NO_MUTATION)
                or row.planned_after_oid != report.candidate_sha):
            invalid("report: forbidden admission or mismatched planned identity")
        oid(row.before_oid)
        oid(row.planned_after_oid)
        if row.observed_after_oid is not None:
            oid(row.observed_after_oid)
        if row.primary_result == Result.NO_OP and (row.before_oid != row.planned_after_oid
                                                  or row.execution_admission != Admission.NO_OP):
            invalid("report: invalid no-op")
    return canonical(report)


def seal_report(raw: bytes) -> ReportIdentity:
    data = closed(strict_json(raw, maximum=64 * 1024 * 1024),
                  tuple(field.name for field in dataclasses.fields(ObservationReport)), "report")
    if (data["schema"] != "ieltmps.bg.result.v1" or data["contract_version"] != "v1"
            or data["contract_sha256"] != CONTRACT_SHA256 or data["controller"] != CONTROLLER
            or type(data["repository_id"]) is not int or data["repository_id"] != REPOSITORY_ID
            or canonical(data) != raw):
        invalid("report: noncanonical or unbound result")
    identifier(data["transaction_id"], "transaction_id")
    identifier(data["request_id"], "request_id")
    sha256(data["request_sha256"])
    oid(data["candidate_sha"])
    parse_release(data["controller_release"])
    if (data["path"] not in ("A", "B") or type(data["destinations"]) is not list
            or any(type(row) is not dict for row in data["destinations"])):
        invalid("report: invalid path/destinations")
    expected = DESTINATIONS_A if data["path"] == "A" else DESTINATIONS_B
    expected_source = "refs/heads/main" if data["path"] == "A" else "refs/heads/dev/current-mainline"
    if (data["source_ref"] != expected_source
            or data["lock_key"] != f"bg07:observe:{REPOSITORY_ID}:{data['path']}:{data['request_id']}"
            or data["lock_state"] != "NOT_APPLICABLE_READ_ONLY_OBSERVATION"
            or data["report_identity"] != "EXTERNAL_SEALED_ENVELOPE"):
        invalid("report: source, lock or sealing identity mismatch")
    if data["candidate_tree"] is not None:
        oid(data["candidate_tree"])
    if type(data["authority_refs"]) is not list or len(data["authority_refs"]) != 2:
        invalid("report: authority references incomplete")
    for reference in data["authority_refs"]:
        parse_authority(reference)
    if (data["request_sent"] is not False or data["execution_admission"] not in ("NOT_REQUESTED", "NO_OP")
            or data["operation_authorization"] not in ("NOT_REQUESTED", "NOT_EVALUATED_NO_MUTATION")
            or data["transition"] not in ("NOT_ATTEMPTED", "NO_OP")
            or tuple(row.get("destination") for row in data["destinations"]) != tuple(
                "refs/heads/" + name for name in expected)):
        invalid("report: observation-only state invariant")
    predicates = ("topology", "check_qualification", "protection_compatibility", "source_acceptance",
                  "obligations", "freshness", "controller_trust", "observer_capability",
                  "permission_boundary", "exact_before_mechanism", "activity", "identity")
    primary_results, technical_results = [], []
    for row in data["destinations"]:
        closed(row, tuple(field.name for field in dataclasses.fields(DestinationReport)), "destination report")
        oid(row["before_oid"])
        oid(row["planned_after_oid"])
        if row["observed_after_oid"] is not None:
            oid(row["observed_after_oid"])
            utc(row["observed_after_at"])
        elif not row["after_unknown_reason"]:
            invalid("report: after state requires explicit unknown reason")
        if (row["request_sent"] is not False or row["execution_admission"] not in ("NOT_REQUESTED", "NO_OP")
                or row["operation_authorization"] not in ("NOT_REQUESTED", "NOT_EVALUATED_NO_MUTATION")
                or row["transition"] not in ("NOT_ATTEMPTED", "NO_OP")
                or row["planned_after_oid"] != data["candidate_sha"]):
            invalid("report: forbidden destination admission")
        try:
            primary, technical = Result(row["primary_result"]), Result(row["technical_result"])
        except (ValueError, TypeError):
            invalid("report: invalid result enum")
        if Result.STOP_AUTHORIZATION_MISSING in (primary, technical):
            invalid("report: observation does not require operation authorization")
        no_op = primary == Result.NO_OP
        if no_op != (row["execution_admission"] == "NO_OP"):
            invalid("report: no-op state mismatch")
        if no_op and (row["before_oid"] != row["planned_after_oid"] or technical != Result.NO_OP
                      or row["operation_authorization"] != "NOT_EVALUATED_NO_MUTATION" or row["transition"] != "NO_OP"):
            invalid("report: unbound no-op")
        for name in predicates:
            verdict = closed(row[name], ("state", "reason", "failures"), "predicate verdict")
            try:
                state = Predicate(verdict["state"])
            except (ValueError, TypeError):
                invalid("report: invalid predicate enum")
            if state == Predicate.NOT_EVALUATED_NO_MUTATION and not no_op:
                invalid("report: unevaluated predicate outside no-op")
            string(verdict["reason"], "predicate reason")
            if type(verdict["failures"]) is not list:
                invalid("report: invalid predicate failures")
        primary_results.append(primary)
        technical_results.append(technical)
    def aggregate(results):
        failures = [result for result in results if result in FAILURE_ORDER]
        return min(failures, key=FAILURE_ORDER.index) if failures else (
            Result.NO_OP if all(result == Result.NO_OP for result in results) else Result.ELIGIBLE)
    if data["primary_result"] != aggregate(primary_results) or data["technical_result"] != aggregate(technical_results):
        invalid("report: aggregate mismatch")
    for key in ("started_at", "completed_at", "oldest_live_read", "expires_at"):
        utc(data[key])
    return ReportIdentity(len(raw), digest_bytes(raw))
