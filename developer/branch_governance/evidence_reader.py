"""Authenticated fixed HTTPS reads, immutable external reports and observation CLI.

The closed deployment context is independently accepted at A1. It contains
digest-bound authority resolutions, never executable code or endpoint overrides.
"""
from __future__ import annotations
import argparse
import base64
import http.client
import os
import re
import ssl
import sys
import time
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit
from developer.branch_governance import eligibility_core as core

API_HOST = "api.github.com"
PREFIX = "/repos/" + core.REPOSITORY
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_PAGES = 1000
MAX_RUN_ATTEMPTS = 1000
READ_PERMISSIONS = ("metadata", "contents", "pull_requests", "checks", "statuses",
                    "actions", "issues", "administration")
TOKEN_ENV = "IELTMPS_BG_READ_TOKEN"
PRIVILEGED_ENV = ("GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
                  "SSH_AUTH_SOCK", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_SSH_COMMAND")


@dataclass(frozen=True)
class Response:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


@dataclass(frozen=True)
class ReadCredential:
    token: str
    token_sha256: str
    repository_ids: tuple[int, ...]
    permissions: tuple[tuple[str, str], ...]
    expires_at: datetime
    principal_id: int
    issuance_authority: core.AuthorityRef

    def validate(self, now: datetime) -> None:
        if (not self.token or "\r" in self.token or "\n" in self.token
                or core.digest_bytes(self.token.encode()) != self.token_sha256
                or self.repository_ids != (core.REPOSITORY_ID,)
                or dict(self.permissions) != {key: "read" for key in READ_PERMISSIONS}
                or self.expires_at <= now or self.principal_id == core.MAINTAINER_ID):
            raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE,
                                     "accepted read-only credential scope unavailable")


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


def _branch(value: object) -> str:
    if type(value) is not str:
        core.invalid("branch: invalid type")
    value = value.removeprefix("refs/heads/")
    if value not in ("main", "dev/current-mainline", *core.DESTINATIONS_A, *core.DESTINATIONS_B):
        core.invalid("branch: outside fixed map")
    return value


def _number(value: object) -> str:
    return str(core.integer(value, "endpoint identifier"))


def endpoint(resource: str, *args: object, page: int | None = None) -> str:
    templates = {
        "repository": (0, lambda: PREFIX),
        "installation_repositories": (0, lambda: "/installation/repositories"),
        "ref": (1, lambda ref: PREFIX + "/git/ref/heads/" + quote(_branch(ref), safe="")),
        "commit": (1, lambda oid: PREFIX + "/git/commits/" + core.oid(oid)),
        "tree": (1, lambda oid: PREFIX + "/git/trees/" + core.oid(oid)),
        "blob": (1, lambda oid: PREFIX + "/git/blobs/" + core.oid(oid)),
        "issue": (1, lambda n: PREFIX + "/issues/" + _number(n)),
        "comment": (1, lambda n: PREFIX + "/issues/comments/" + _number(n)),
        "comments": (1, lambda n: PREFIX + "/issues/" + _number(n) + "/comments"),
        "pulls": (0, lambda: PREFIX + "/pulls"),
        "checks": (1, lambda oid: PREFIX + "/commits/" + core.oid(oid) + "/check-runs"),
        "statuses": (1, lambda oid: PREFIX + "/commits/" + core.oid(oid) + "/statuses"),
        "runs": (1, lambda oid: PREFIX + "/actions/runs?head_sha=" + core.oid(oid)),
        "run": (1, lambda n: PREFIX + "/actions/runs/" + _number(n)),
        "attempt": (2, lambda n, a: PREFIX + "/actions/runs/" + _number(n) + "/attempts/" + _number(a)),
        "jobs": (2, lambda n, a: PREFIX + "/actions/runs/" + _number(n) + "/attempts/" + _number(a) + "/jobs"),
        "workflow": (1, lambda n: PREFIX + "/actions/workflows/" + _number(n)),
        "rulesets": (0, lambda: PREFIX + "/rulesets"),
        "ruleset": (1, lambda n: PREFIX + "/rulesets/" + _number(n)),
        "branch_rules": (1, lambda ref: PREFIX + "/rules/branches/" + quote(_branch(ref), safe="")),
        "branch": (1, lambda ref: PREFIX + "/branches/" + quote(_branch(ref), safe="")),
        "protection": (1, lambda ref: PREFIX + "/branches/" + quote(_branch(ref), safe="") + "/protection"),
    }
    if resource not in templates or len(args) != templates[resource][0]:
        core.invalid("unknown read endpoint")
    path = templates[resource][1](*args)
    query = []
    if resource == "pulls":
        query += ["state=open", "sort=created", "direction=asc"]
    if resource == "checks":
        query += ["filter=all"]
    if resource in ("rulesets", "ruleset"):
        query += ["includes_parents=true"]
    if page is not None:
        if type(page) is not int or not 1 <= page <= MAX_PAGES:
            core.invalid("invalid pagination")
        query += ["per_page=100", "page=" + str(page)]
    return path + (("&" if "?" in path else "?") + "&".join(query) if query else "")


def _https_get(path: str, headers: dict[str, str]) -> Response:
    connection = http.client.HTTPSConnection(API_HOST, timeout=20, context=ssl.create_default_context())
    try:
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "response exceeds bounded read")
        return Response(response.status, tuple(response.getheaders()), raw)
    finally:
        connection.close()


class ReadClient:
    def __init__(self, credential: ReadCredential, clock=None, transport=None):
        self.clock = clock or SystemClock()
        credential.validate(self.clock.now())
        self.credential = credential
        self._transport = transport or _https_get
        self.records: list[core.EvidenceObject] = []
        self.started_at = self.clock.now()
        self.trace: list[tuple[str, str, int]] = []

    def read(self, resource: str, *args: object, page: int | None = None,
             missing_ok: bool = False) -> tuple[object, core.EvidenceObject, Response]:
        path = endpoint(resource, *args, page=page)
        self.credential.validate(self.clock.now())
        headers = {"Authorization": "Bearer " + self.credential.token,
                   "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                   "User-Agent": core.CONTROLLER}
        for attempt in range(3):
            now = self.clock.now()
            if (now - self.started_at).total_seconds() > core.LIFETIME_SECONDS:
                raise core.DecisionError(core.Result.STOP_STALE_OID, "read lifetime exhausted")
            response = None
            try:
                response = self._transport(path, headers)
            except (OSError, TimeoutError, http.client.HTTPException):
                pass
            if response is not None:
                self.trace.append(("GET", path, response.status))
                if 300 <= response.status < 400:
                    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "redirect rejected")
                if response.status == 404 and missing_ok:
                    record = self._record(path, response.body, now, "HTTP_404")
                    return None, record, response
                if response.status in (400, 401, 403, 404, 422):
                    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE,
                                             "required read denied or object unavailable", (path,))
                if not (response.status >= 500 or response.status == 429):
                    if response.status != 200:
                        raise core.DecisionError(core.Result.API_ERROR, "unexpected read status", (path,))
                    try:
                        data = core.strict_json(response.body, maximum=MAX_RESPONSE_BYTES)
                    except core.DecisionError:
                        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE,
                                                 "malformed native evidence", (path,)) from None
                    return data, self._record(path, response.body, now, "AUTHENTICATED_HTTPS_GET"), response
            if attempt == 2:
                break
            delay = (1, 3)[attempt]
            hdr = {key.lower(): value for key, value in response.headers} if response else {}
            if "retry-after" in hdr:
                if not re.fullmatch(r"\d+", hdr["retry-after"]) or int(hdr["retry-after"]) > 30:
                    break
                delay = int(hdr["retry-after"])
            if (self.clock.now() - self.started_at).total_seconds() + delay > core.LIFETIME_SECONDS:
                break
            self.clock.sleep(delay)
        raise core.DecisionError(core.Result.API_ERROR, "read retries exhausted or deferred", (path,))

    def _record(self, path, raw, observed, provenance):
        result = core.EvidenceObject(path + ":" + core.digest_bytes(raw), "HTTPS_RESPONSE",
                                    core.REPOSITORY_ID, raw, observed, True, provenance, path)
        self.records.append(result)
        return result

    def collection(self, resource: str, *args: object, key: str | None = None) -> tuple[dict, ...]:
        items, seen, expected_total = [], set(), None
        for page in range(1, MAX_PAGES + 1):
            data, _, response = self.read(resource, *args, page=page)
            if key is None:
                batch = data
            else:
                if type(data) is not dict or type(data.get("total_count")) is not int:
                    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "pagination total missing")
                if expected_total is None:
                    expected_total = data["total_count"]
                if data["total_count"] != expected_total:
                    raise core.DecisionError(core.Result.STOP_STALE_OID, "pagination total changed")
                batch = data.get(key)
            if type(batch) is not list or len(batch) > 100:
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "incomplete collection page")
            for item in batch:
                if type(item) is not dict:
                    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "malformed page item")
                identity = (item.get("ruleset_id"), item.get("type"), core.canonical(item)) if resource == "branch_rules" else item.get("id")
                if ((resource != "branch_rules" and type(identity) is not int)
                        or (resource == "branch_rules" and (type(item.get("ruleset_id")) is not int
                                                           or type(item.get("type")) is not str))
                        or identity in seen):
                    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "duplicate or malformed page item")
                seen.add(identity)
                items.append(item)
            link = {name.lower(): value for name, value in response.headers}.get("link", "")
            links = re.findall(r'<([^>]+)>;\s*rel="next"', link)
            if len(links) > 1:
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "ambiguous pagination")
            if links:
                got = urlsplit(links[0])
                want = urlsplit("https://" + API_HOST + endpoint(resource, *args, page=page + 1))
                if (got.scheme, got.netloc, got.path, sorted(parse_qsl(got.query))) != (
                        want.scheme, want.netloc, want.path, sorted(parse_qsl(want.query))) or got.fragment:
                    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "untrusted pagination link")
            elif len(batch) < 100 or (expected_total is not None and len(items) == expected_total):
                if expected_total is not None and len(items) != expected_total:
                    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "truncated collection")
                return tuple(items)
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "pagination bound exhausted")

    def request(self, method: str, url: str, body: bytes | None = None):
        raise core.DecisionError(core.Result.STOP_INVALID_INPUT, "use a fixed typed read endpoint")


def _object(value, label):
    if type(value) is not dict:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, label + " unavailable")
    return value


def _claim_inventory(comments):
    return core.digest_bytes(core.canonical(tuple(
        (item["id"], item.get("user", {}).get("id"), item.get("created_at"), item.get("updated_at"),
         core.digest_bytes(item.get("body", "").encode()))
        for item in sorted(comments, key=lambda item: item["id"]))))


def authenticate_authority(reference: core.AuthorityRef, reader: ReadClient,
                           resolution: dict | None = None) -> core.AuthorityFact:
    issue = _object(reader.read("issue", reference.issue_number)[0], "issue")
    comments = reader.collection("comments", reference.issue_number)
    if reference.comment_id_or_issue_body_id == issue.get("id"):
        obj = issue
    else:
        obj = _object(reader.read("comment", reference.comment_id_or_issue_body_id)[0], "comment")
        matches = [item for item in comments if item["id"] == reference.comment_id_or_issue_body_id]
        if len(matches) != 1 or matches[0] != obj:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "authority direct/collection mismatch")
    body = obj.get("body")
    if type(body) is not str:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "authority body unavailable")
    raw = body.encode("utf-8", "strict")
    if (issue.get("number") != reference.issue_number
            or issue.get("url") != "https://" + API_HOST + PREFIX + "/issues/" + str(reference.issue_number)
            or obj.get("issue_url", issue.get("url")) != issue.get("url")
            or obj.get("user", {}).get("id") != reference.author_user_id
            or reference.author_user_id != core.MAINTAINER_ID
            or obj.get("author_association") not in ("OWNER", "MEMBER", "COLLABORATOR")
            or obj.get("created_at") != reference.published_at or len(raw) != reference.utf8_bytes
            or core.digest_bytes(raw) != reference.sha256 or reference.applicable_clause not in body):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT,
                                 "authority author, association, clause or raw identity mismatch", (reference.identity,))
    if core.utc(reference.observed_at) > reader.clock.now():
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "authority observed in future")
    reader.records.append(core.EvidenceObject(reference.identity, "AUTHORITY_BODY", core.REPOSITORY_ID,
                         raw, reader.clock.now(), True, "DIRECT_AND_COMPLETE_COLLECTION", str(reference.issue_number)))
    if resolution is not None:
        if (resolution["issue_body_sha256"] != core.digest_bytes(issue.get("body", "").encode())
                or resolution["comment_inventory_sha256"] != _claim_inventory(comments)):
            raise core.DecisionError(core.Result.STOP_STALE_OID, "authority/revocation inventory changed")
        if resolution["status"] != "ACCEPTED" or resolution["publication_readback"] != "CLOSED":
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "acceptance/readback unresolved")
        if resolution["revoked"] is not False or resolution["contradictory"] is not False:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "revoked/contradictory authority")
    return core.AuthorityFact(reference, core.passed("raw authority and current association authenticated"))


def authenticate_content(reference: core.ContentRef, reader: ReadClient) -> core.EvidenceObject:
    commit = _object(reader.read("commit", reference.commit_sha)[0], "content commit")
    if commit.get("sha") != reference.commit_sha:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "content commit mismatch")
    tree_oid = core.oid(_object(commit.get("tree"), "content tree").get("sha"))
    parts = reference.path.split("/")
    for index, part in enumerate(parts):
        tree = _object(reader.read("tree", tree_oid)[0], "content tree")
        if tree.get("sha") != tree_oid or tree.get("truncated") is not False or type(tree.get("tree")) is not list:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "incomplete content tree")
        matches = [item for item in tree["tree"] if item.get("path") == part]
        if len(matches) != 1:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "content path unavailable")
        entry = matches[0]
        if index == len(parts) - 1:
            if entry.get("type") != "blob" or entry.get("sha") != reference.git_blob:
                raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "path/blob mismatch")
        else:
            if entry.get("type") != "tree":
                raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "non-tree path component")
            tree_oid = core.oid(entry.get("sha"))
    blob = _object(reader.read("blob", reference.git_blob)[0], "blob")
    try:
        raw = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
    except (ValueError, KeyError, TypeError):
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "blob bytes unavailable") from None
    if (blob.get("encoding") != "base64" or blob.get("sha") != reference.git_blob
            or len(raw) != reference.utf8_bytes or core.git_blob(raw) != reference.git_blob
            or core.digest_bytes(raw) != reference.sha256):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "raw blob identity mismatch")
    result = core.EvidenceObject(reference.identity, "GIT_BLOB", core.REPOSITORY_ID, raw,
                                 reader.clock.now(), True, "COMMIT_TREE_PATH_AND_RAW_BLOB", reference.path)
    reader.records.append(result)
    return result


CONFIG_FIELDS = (
    "schema", "repository_id", "host", "release_root", "report_root", "invocation_identity",
    "environment", "capability", "authority_records", "source_records", "check_records",
    "obligation_records", "dependency_records", "policy_refs", "accepted_rule_digests",
    "future_permission", "exact_before", "administration_evidence",
)
RESOLUTION_FIELDS = ("reference", "role", "status", "publication_readback", "readback_authority",
                     "revoked", "contradictory", "issue_body_sha256", "comment_inventory_sha256", "bindings")


BINDING_FIELDS = {
    "source": ("candidate_sha", "candidate_tree", "source_ref"),
    "check": ("native_id", "candidate_sha", "app_id", "context", "run_id", "run_attempt", "event",
              "workflow_id", "workflow_path", "executing_commit", "executing_blob"),
    "dependency": ("issue", "candidate_sha", "candidate_tree", "applicable", "technical_scope_accepted"),
    "delivery": ("candidate_sha", "candidate_tree", "tested_sha", "tested_tree", "issue", "applicable"),
    "capability": ("token_sha256", "principal_id", "repository_ids", "permissions"),
    "obligation": ("obligation", "candidate_sha", "classification", "direct_applicability", "satisfied"),
    "future_permission": ("single_operation_confinement", "no_bypass", "no_unrelated_write"),
    "exact_before": ("mechanism", "beforeOid_required", "force"),
    "legacy_app": ("native_id", "app_id", "candidate_sha", "context", "native_rule_accepts"),
    "administration": ("content_sha256", "read_only", "complete"),
    "policy": ("contract_version",),
    "concurrent_operation": ("destination", "active"),
}


def parse_context(raw: bytes) -> dict:
    context = core.closed(core.strict_json(raw, maximum=8 * 1024 * 1024),
                          ("configuration", "request_authority", "release_readback", "request_readback"), "context")
    config = core.closed(context["configuration"], CONFIG_FIELDS, "configuration")
    if (config["schema"] != "ieltmps.bg.context.v1" or type(config["repository_id"]) is not int
            or config["repository_id"] != core.REPOSITORY_ID or config["host"] != API_HOST):
        core.invalid("configuration: repository or host")
    for key in ("release_root", "report_root", "invocation_identity"):
        core.string(config[key], key)
    core.parse_authority(context["request_authority"])
    core.parse_authority(context["release_readback"])
    core.parse_authority(context["request_readback"])
    for key in ("authority_records", "source_records", "check_records", "obligation_records",
                "dependency_records", "policy_refs", "accepted_rule_digests"):
        if type(config[key]) is not list or len(config[key]) > 512:
            core.invalid("configuration: invalid " + key)
    seen = set()
    for record in config["authority_records"]:
        core.closed(record, RESOLUTION_FIELDS, "authority resolution")
        reference = core.parse_authority(record["reference"])
        resolution_identity = (reference, record["role"], core.canonical(record["bindings"]))
        if resolution_identity in seen:
            core.invalid("configuration: duplicate authority resolution")
        seen.add(resolution_identity)
        core.parse_authority(record["readback_authority"])
        for key in ("issue_body_sha256", "comment_inventory_sha256"):
            core.sha256(record[key])
        for key in ("revoked", "contradictory"):
            if type(record[key]) is not bool:
                core.invalid("configuration: boolean required")
        if record["role"] not in BINDING_FIELDS:
            core.invalid("configuration: unsupported authority role")
        core.closed(record["bindings"], BINDING_FIELDS[record["role"]], "authority bindings")
        if record["status"] not in ("ACCEPTED", "PENDING", "REJECTED"):
            core.invalid("configuration: acceptance state")
        if record["publication_readback"] not in ("CLOSED", "PENDING"):
            core.invalid("configuration: publication state")
    for ref in config["policy_refs"]:
        core.parse_evidence_ref(ref)
    for record in config["accepted_rule_digests"]:
        core.closed(record, ("destination", "sha256"), "rule binding")
        _branch(record["destination"])
        core.sha256(record["sha256"])
    for record in config["source_records"]:
        core.closed(record, ("authority", "candidate_sha", "candidate_tree", "provenance", "validation",
                            "additional_validation"), "source record")
        core.parse_authority(record["authority"])
        core.oid(record["candidate_sha"])
        core.oid(record["candidate_tree"])
        for key in ("provenance", "validation", "additional_validation"):
            if type(record[key]) is not list:
                core.invalid("source evidence must be a list")
            for ref in record[key]:
                core.parse_evidence_ref(ref)
    return context


def _resolution(config, reference, role=None, bindings=None):
    records = [item for item in config["authority_records"]
               if core.parse_authority(item["reference"]) == reference
               and (role is None or item["role"] == role)]
    if bindings is not None and records:
        records = [item for item in records if all(item["bindings"].get(key) == value
                                                  for key, value in bindings.items())]
        if not records:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "accepted authority applicability mismatch")
    if not records:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "accepted authority resolution unavailable")
    if len(records) > 1:
        # A raw retained reference may serve several accepted roles. That never
        # transfers a semantic binding: role-specific callers select it exactly.
        shared = ("status", "publication_readback", "readback_authority", "revoked", "contradictory",
                  "issue_body_sha256", "comment_inventory_sha256")
        if role is not None or any(any(item[key] != records[0][key] for key in shared) for item in records[1:]):
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "ambiguous authority resolution")
        records.sort(key=lambda item: (item["role"], core.canonical(item["bindings"])))
    return records[0]


def _authority_body(reader, reference):
    for record in reversed(reader.records):
        if record.kind == "AUTHORITY_BODY" and record.identity == reference.identity:
            return record.raw.decode("utf-8", "strict")
    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "authenticated authority body unavailable")


def _accepted(config, reference, reader, role=None, bindings=None):
    resolution = _resolution(config, reference, role, bindings)
    fact = authenticate_authority(reference, reader, resolution)
    readback = core.parse_authority(resolution["readback_authority"])
    if readback == reference:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "publication cannot close its own readback")
    authenticate_authority(readback, reader)
    if reference.sha256 not in _authority_body(reader, readback):
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "readback does not bind publication identity")
    if bindings is not None and any(resolution["bindings"].get(key) != value for key, value in bindings.items()):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "accepted authority applicability mismatch")
    return core.AuthorityFact(reference, fact.verdict, resolution["bindings"].get("candidate_sha"),
                              resolution["bindings"].get("candidate_tree"),
                              core.digest_bytes(core.canonical(resolution["bindings"])))


def _effective_authority(reference, readback, role, bindings, reader):
    """Authenticate a current, independently published resolution of one identity.

    The Maintainer readback carries the existing resolution fields and two frozen
    issue inventories. Only that readback is omitted from its own inventory:
    its body cannot contain its own hash. All other comments, including earlier
    revocations and supersessions, are bound. Any later comment invalidates the
    resolution; no alternative release, request or readback is selected.

    These bootstrap resolutions live in authenticated readback bodies outside
    the release configuration. Putting release/request references inside the
    configuration would create a configuration/acceptance hash cycle.
    """
    if readback == reference:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "publication cannot close its own readback")
    fact = authenticate_authority(reference, reader)
    authenticate_authority(readback, reader)
    body = _authority_body(reader, readback)
    begin, end = "<!-- BEGIN BG-AUTHORITY-RESOLUTION-V1 -->\n", "<!-- END BG-AUTHORITY-RESOLUTION-V1 -->"
    if body.count(begin) != 1 or body.count(end) != 1:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "effective authority resolution unavailable")
    try:
        raw = body.split(begin, 1)[1].split(end, 1)[0].encode("utf-8", "strict")
        resolution = core.closed(core.strict_json(raw), (
            "reference", "role", "bindings", "status", "publication_readback", "revoked",
            "superseded", "contradictory", "issue_body_sha256", "comment_inventory_sha256",
            "readback_issue_body_sha256", "readback_comment_inventory_sha256"), "effective resolution")
        resolved = core.parse_authority(resolution["reference"])
        for key in ("issue_body_sha256", "comment_inventory_sha256",
                    "readback_issue_body_sha256", "readback_comment_inventory_sha256"):
            core.sha256(resolution[key])
        core.closed(resolution["bindings"], tuple(bindings), "effective authority bindings")
        if any(type(resolution[key]) is not bool for key in ("revoked", "superseded", "contradictory")):
            raise ValueError("resolution boolean unavailable")
        if resolution["status"] not in ("ACCEPTED", "PENDING", "REJECTED") or resolution["publication_readback"] not in ("CLOSED", "PENDING"):
            raise ValueError("resolution status unavailable")
    except (core.DecisionError, ValueError, KeyError, TypeError, UnicodeError):
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "incomplete effective authority resolution") from None
    if resolved != reference or resolution["role"] != role or resolution["bindings"] != bindings:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "effective authority identity/applicability mismatch")
    if core.utc(readback.published_at) < core.utc(reference.published_at):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "readback predates publication")
    inventories = {}
    for number in sorted({reference.issue_number, readback.issue_number}):
        issue = _object(reader.read("issue", number)[0], "effective authority issue")
        comments = reader.collection("comments", number)
        if (issue.get("number") != number
                or issue.get("url") != "https://" + API_HOST + PREFIX + "/issues/" + str(number)
                or type(issue.get("comments")) is not int or issue["comments"] != len(comments)
                or type(issue.get("body")) is not str
                or any(type(item.get("body")) is not str or type(item.get("user")) is not dict
                       or type(item["user"].get("id")) is not int
                       or type(item.get("created_at")) is not str or type(item.get("updated_at")) is not str
                       for item in comments)):
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "effective authority collection incomplete")
        inventories[number] = (core.digest_bytes(issue["body"].encode()), _claim_inventory(tuple(
            item for item in comments if not (number == readback.issue_number
                and item["id"] == readback.comment_id_or_issue_body_id))))
    if (inventories[reference.issue_number] != (resolution["issue_body_sha256"], resolution["comment_inventory_sha256"])
            or inventories[readback.issue_number] != (resolution["readback_issue_body_sha256"], resolution["readback_comment_inventory_sha256"])):
        raise core.DecisionError(core.Result.STOP_STALE_OID, "effective authority/revocation inventory changed")
    if any(resolution[key] for key in ("revoked", "superseded", "contradictory")):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "revoked/superseded/contradictory authority")
    if resolution["status"] != "ACCEPTED" or resolution["publication_readback"] != "CLOSED":
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "effective acceptance/readback unresolved")
    raw = core.canonical({"reference": core.document(reference), "readback": core.document(readback),
                          "role": role, "bindings": bindings})
    reader.records.append(core.EvidenceObject(role + ":" + reference.identity,
        "EFFECTIVE_AUTHORITY_RESOLUTION", core.REPOSITORY_ID, raw, reader.clock.now(), True,
        "MAINTAINER_READBACK_AND_COMPLETE_INVENTORIES", str(reference.issue_number)))
    return fact


def _controller_bindings(release):
    return {"controller": release.controller, "source_commit": release.source_commit,
            "source_tree": release.source_tree, "configuration_sha256": release.configuration_sha256,
            "executable_manifest_sha256": release.executable_manifest_sha256,
            "invocation_identity": release.invocation_identity}


def _request_bindings(request):
    return {"request_sha256": core.digest_bytes(core.canonical(core.request_document(request))),
            "event": request.event, "transaction_id": request.transaction_id, "request_id": request.request_id}


def _external(path, release_root, *, directory=False):
    raw = Path(path)
    if not raw.is_absolute() or raw.is_symlink():
        raise core.DecisionError(core.Result.STOP_INVALID_INPUT, "external absolute path required")
    resolved = raw.resolve(strict=True)
    if resolved == release_root or release_root in resolved.parents:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "external input/output inside release")
    if directory != resolved.is_dir():
        raise core.DecisionError(core.Result.STOP_INVALID_INPUT, "external path has wrong type")
    for parent in (raw, *raw.parents):
        if parent.is_symlink() or (hasattr(parent, "is_junction") and parent.is_junction()):
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "external path alias")
    return resolved


def _local_release(context, request):
    config = context["configuration"]
    release = request.controller_acceptance.release
    if core.digest_bytes(core.canonical(config)) != release.configuration_sha256:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "configuration digest mismatch")
    root = Path(config["release_root"]).resolve(strict=True)
    if root != Path(__file__).resolve().parents[2] or config["invocation_identity"] != release.invocation_identity:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "unaccepted release location/invoker")
    for item in release.executables:
        path = root / item.path
        if path.is_symlink() or root not in path.resolve(strict=True).parents:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "release path alias")
        raw = path.read_bytes()
        if (len(raw), core.digest_bytes(raw), core.git_blob(raw)) != (item.utf8_bytes, item.sha256, item.git_blob):
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "executable content changed")
    if (core.digest_bytes(Path(sys.executable).resolve(strict=True).read_bytes()) != release.python_sha256
            or sys.version_info[:2] != (3, 12)):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "unaccepted Python identity")
    env = core.closed(config["environment"], ("python_version", "platform", "variables", "isolated_release",
                      "no_inherited_credentials", "storage_append_only"), "environment")
    if core.digest_bytes(core.canonical(env)) != release.environment_sha256:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "environment digest mismatch")
    if (env["python_version"] != sys.version.split()[0] or env["platform"] != sys.platform
            or any(env[key] is not True for key in (
                "isolated_release", "no_inherited_credentials", "storage_append_only"))
            or type(env["variables"]) is not dict):
        raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "trusted invocation unproven")
    if not (sys.flags.ignore_environment and sys.flags.no_user_site and sys.dont_write_bytecode):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "accepted -E -s -B invocation required")
    if any(os.environ.get(key) for key in PRIVILEGED_ENV):
        raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "ambient credentials rejected")
    for key, expected in env["variables"].items():
        if key == TOKEN_ENV or type(expected) is not str or os.environ.get(key) != expected:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "invocation environment differs")
    _external(config["report_root"], root, directory=True)
    return root


def credential_from_context(context, clock):
    cap = core.closed(context["configuration"]["capability"], (
        "token_sha256", "repository_ids", "permissions", "expires_at", "principal_id",
        "issuance_authority", "no_bypass", "no_deploy_keys", "no_inherited_write"), "capability")
    if any(cap[key] is not True for key in ("no_bypass", "no_deploy_keys", "no_inherited_write")):
        raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "observer confinement unproven")
    if any(os.environ.get(key) for key in PRIVILEGED_ENV):
        raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "ambient credentials rejected")
    core.sha256(cap["token_sha256"])
    core.integer(cap["principal_id"], "principal")
    if type(cap["repository_ids"]) is not list or type(cap["permissions"]) is not dict:
        core.invalid("capability: invalid scope")
    credential = ReadCredential(os.environ.get(TOKEN_ENV, ""), cap["token_sha256"],
                                tuple(cap["repository_ids"]), tuple(sorted(cap["permissions"].items())),
                                core.utc(cap["expires_at"]), cap["principal_id"],
                                core.parse_authority(cap["issuance_authority"]))
    credential.validate(clock.now())
    return credential


def _retain_role_identity(role, configured, config, reader, verdict):
    """Retain a role's exact authority/readback state independently of its verdict."""
    identity = {"role": role, "configured": configured, "verdict": core.document(verdict)}
    reference = core.parse_authority(configured["authority"]) if configured["authority"] is not None else None
    if reference is not None:
        resolution = _resolution(config, reference, role)
        readback = core.parse_authority(resolution["readback_authority"])
        inventories = []
        for number in sorted({reference.issue_number, readback.issue_number}):
            issue = _object(reader.read("issue", number)[0], "role authority issue")
            comments = reader.collection("comments", number)
            if (issue.get("number") != number
                    or issue.get("url") != "https://" + API_HOST + PREFIX + "/issues/" + str(number)
                    or type(issue.get("id")) is not int or type(issue.get("body")) is not str
                    or type(issue.get("comments")) is not int or issue["comments"] != len(comments)
                    or any(type(item.get("body")) is not str or type(item.get("user")) is not dict
                           or type(item["user"].get("id")) is not int
                           or type(item.get("created_at")) is not str or type(item.get("updated_at")) is not str
                           for item in comments)):
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE,
                                         "independent role inventory incomplete", (reference.identity, readback.identity))
            inventories.append((number, issue["id"], core.digest_bytes(issue["body"].encode()),
                                _claim_inventory(comments)))
        identity.update(reference=core.document(reference), readback=core.document(readback),
                        authority_sha256=core.digest_bytes(_authority_body(reader, reference).encode()),
                        readback_sha256=core.digest_bytes(_authority_body(reader, readback).encode()),
                        resolution=resolution, inventories=tuple(inventories))
    raw = core.canonical(identity)
    reader.records.append(core.EvidenceObject(role + ":" + core.digest_bytes(raw), "INDEPENDENT_ROLE_STATE",
        core.REPOSITORY_ID, raw, reader.clock.now(), True,
        "AUTHENTICATED_ROLE_AND_COMPLETE_INVENTORIES" if reference else "EXPLICIT_CONFIGURED_UNAVAILABLE", role))
    return verdict


def _permission_verdict(value, config, reader):
    item = core.closed(value, ("state", "authority"), "future permission")
    if item["state"] == "UNAVAILABLE" and item["authority"] is None:
        return _retain_role_identity("future_permission", item, config, reader,
            core.failed(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE,
                        "future single-operation write confinement is not established"))
    if item["state"] != "ESTABLISHED":
        core.invalid("future permission: unknown state")
    verdict = _accepted(config, core.parse_authority(item["authority"]), reader, "future_permission",
                        {"single_operation_confinement": True, "no_bypass": True, "no_unrelated_write": True}).verdict
    return _retain_role_identity("future_permission", item, config, reader, verdict)


def _mechanism_verdict(value, config, reader):
    item = core.closed(value, ("state", "authority"), "exact-before mechanism")
    if item["state"] == "UNAVAILABLE" and item["authority"] is None:
        return _retain_role_identity("exact_before", item, config, reader,
            core.failed(core.Result.STOP_EXACT_BEFORE_GUARANTEE_UNAVAILABLE, "mechanism evidence unavailable"))
    if item["state"] != "DOCUMENTED":
        core.invalid("mechanism: unknown state")
    verdict = _accepted(config, core.parse_authority(item["authority"]), reader, "exact_before",
                        {"mechanism": "GitHub.GraphQL.updateRefs", "beforeOid_required": True, "force": False}).verdict
    return _retain_role_identity("exact_before", item, config, reader, verdict)


def authenticate_context(context, request, reader) -> core.ControllerBinding:
    _local_release(context, request)
    config, release = context["configuration"], request.controller_acceptance.release
    credential = reader.credential
    credential.validate(reader.clock.now())
    if credential != credential_from_context(context, reader.clock):
        raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "reader credential differs")
    repository = _object(reader.read("repository")[0], "repository")
    if repository.get("id") != core.REPOSITORY_ID:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "wrong repository")
    permissions = repository.get("permissions", {})
    if any(permissions.get(name) is True for name in ("admin", "maintain", "push")):
        raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "observed write capability")
    repositories = reader.collection("installation_repositories", key="repositories")
    if tuple(item["id"] for item in repositories) != (core.REPOSITORY_ID,):
        raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "token repository scope differs")
    readback = core.parse_authority(context["release_readback"])
    acceptance = _effective_authority(request.controller_acceptance.authority, readback,
                                      "controller", _controller_bindings(release), reader)
    if readback == request.controller_acceptance.authority:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "self-referential release readback")
    authenticate_authority(readback, reader)
    clause = _authority_body(reader, request.controller_acceptance.authority)
    readback_body = _authority_body(reader, readback)
    required = (core.CONTROLLER, core.CONTRACT_SHA256, release.source_commit, release.source_tree,
                release.executable_manifest_sha256, release.configuration_sha256, release.python_sha256,
                release.environment_sha256, release.invocation_identity, *core.ENTRYPOINTS, core.EVENT_A, core.EVENT_B)
    # The separate A1 publication must explicitly accept the delivered identity
    # and close publication readback; an unaccepted checkout cannot supply this.
    if (any(value not in clause for value in required)
            or request.controller_acceptance.authority.sha256 not in readback_body
            or "PUBLICATION_READBACK_CLOSED" not in readback_body
            or "DELIVERED_CONTROLLER_ACCEPTED" not in readback_body):
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "effective independent release acceptance absent")
    commit = _object(reader.read("commit", release.source_commit)[0], "release commit")
    if (commit.get("sha"), commit.get("tree", {}).get("sha")) != (release.source_commit, release.source_tree):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "release commit/tree differs")
    for item in release.executables:
        authenticate_content(core.ContentRef(core.REPOSITORY_ID, release.source_commit, item.path,
                                             item.git_blob, item.utf8_bytes, item.sha256), reader)
    capability = _accepted(config, credential.issuance_authority, reader, "capability",
                           {"token_sha256": credential.token_sha256, "principal_id": credential.principal_id,
                            "repository_ids": [core.REPOSITORY_ID], "permissions": dict(credential.permissions)})
    request_authority = core.parse_authority(context["request_authority"])
    request_sha = core.digest_bytes(core.canonical(core.request_document(request)))
    requestor = _effective_authority(request_authority, core.parse_authority(context["request_readback"]),
                                     "request", _request_bindings(request), reader)
    request_body = _authority_body(reader, request_authority)
    if request_sha not in request_body or request.event not in request_body:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "manual request exact binding absent")
    return core.ControllerBinding(release, acceptance, requestor, capability.verdict,
                                  _permission_verdict(config["future_permission"], config, reader),
                                  _mechanism_verdict(config["exact_before"], config, reader),
                                  core.canonical(config), reader.clock.now(), request_sha, tuple(reader.records))


def _read_ref(full_ref, reader):
    ref, record, _ = reader.read("ref", full_ref)
    ref = _object(ref, "ref")
    obj = _object(ref.get("object"), "ref object")
    if ref.get("ref") != full_ref or obj.get("type") != "commit":
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "ref does not resolve to a commit")
    commit_oid = core.oid(obj.get("sha"))
    commit, commit_record, _ = reader.read("commit", commit_oid)
    commit = _object(commit, "commit")
    if commit.get("sha") != commit_oid:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "commit identity mismatch")
    tree = core.oid(_object(commit.get("tree"), "commit tree").get("sha"))
    return core.RefFact(full_ref, commit_oid, tree, record.observed_at,
                        (record.identity, commit_record.identity))


def _read_graph(before, candidate, reader):
    graph, pending = {}, [candidate, before]
    while pending:
        current = pending.pop()
        if current in graph:
            continue
        if len(graph) >= 10000:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "complete graph exceeds read bound")
        commit, record, _ = reader.read("commit", current)
        commit = _object(commit, "graph commit")
        if commit.get("sha") != current or type(commit.get("parents")) is not list:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "incomplete graph vertex")
        parents = tuple(core.oid(item.get("sha")) for item in commit["parents"])
        if len(parents) != len(set(parents)) or current in parents:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "invalid graph parent identities")
        graph[current] = core.CommitFact(current, parents)
        pending.extend(parents)
    return core.AncestryFact(before, candidate, None, True, "COMPLETE_PARENT_GRAPH",
                             commits=tuple(graph[key] for key in sorted(graph)))


def _read_reference(value, config, reader):
    reference = core.parse_evidence_ref(value)
    return (_accepted(config, reference, reader) if isinstance(reference, core.AuthorityRef)
            else authenticate_content(reference, reader))


def _read_source(request, config, reader, *, include_artifacts=True):
    entries = [item for item in config["source_records"]
               if item["candidate_sha"] == request.candidate_sha]
    if len(entries) != 1:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "exact accepted source record unavailable")
    record = entries[0]
    reference = core.parse_authority(record["authority"])
    if reference != request.source_acceptance.authority or record["candidate_tree"] != request.source_acceptance.candidate_tree:
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "source acceptance tree/authority mismatch")
    fact = _accepted(config, reference, reader, "source",
                     {"candidate_sha": request.candidate_sha, "candidate_tree": record["candidate_tree"],
                      "source_ref": request.source_ref})
    if not include_artifacts:
        return fact
    if not record["provenance"] or not record["validation"]:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "source provenance/validation unavailable")
    retained = []
    for item in (*record["provenance"], *record["validation"], *record["additional_validation"]):
        _read_reference(item, config, reader)
        retained.append(core.parse_evidence_ref(item).identity)
    return core.AuthorityFact(reference, fact.verdict, request.candidate_sha, record["candidate_tree"],
                              fact.bindings_sha256, tuple(retained))


CHECK_RECORD_FIELDS = (
    "kind", "native_id", "candidate_sha", "app_id", "context", "authority", "artifacts",
    "workflow_content", "workflow_id", "run_id", "run_attempt", "event", "legacy_app_provenance",
)


def _native_job_attempt(run, check, reader, attempts):
    """Authenticate original execution, including inherited partial-rerun jobs.

    Collection membership corroborates an explicit native run_attempt; it never
    supplies a missing attempt. The cache lasts only for this acquisition pass.
    """
    run_id, current = run["id"], run["run_attempt"]
    check_url = "https://" + API_HOST + PREFIX + "/check-runs/" + str(check["id"])
    run_url = "https://" + API_HOST + endpoint("run", run_id)
    if (check.get("url") != check_url or run.get("repository", {}).get("id") != core.REPOSITORY_ID
            or run.get("url") != run_url or check.get("head_sha") != run.get("head_sha")):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT,
                                 "native check/repository/run association mismatch", (check_url,))
    if current > MAX_RUN_ATTEMPTS:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "run attempt bound exhausted", (run_url,))
    appearances = []
    for number in range(1, current + 1):
        key = (core.REPOSITORY_ID, run_id, number)
        if key not in attempts:
            detail = _object(reader.read("attempt", run_id, number)[0], "run attempt")
            expected = {"id": run_id, "run_attempt": number, "head_sha": run["head_sha"],
                        "workflow_id": run["workflow_id"], "check_suite_id": run["check_suite_id"],
                        "run_number": run["run_number"], "event": run["event"]}
            if (any(detail.get(field) != value for field, value in expected.items())
                    or detail.get("repository", {}).get("id") != core.REPOSITORY_ID
                    or detail.get("url") != run_url):
                raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT,
                                         "attempt repository/workflow/run binding mismatch", (run_url,))
            attempts[key] = reader.collection("jobs", run_id, number, key="jobs")
        appearances.extend((number, job) for job in attempts[key])
    matches = [(number, job) for number, job in appearances if job.get("check_run_url") == check_url]
    if not matches:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "native job association unavailable", (check_url,))
    ids = {job.get("id") for _, job in matches}
    if len(ids) != 1 or any(type(identifier) is not int or identifier <= 0 for identifier in ids):
        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "ambiguous native job identity", (check_url,))
    job_id = next(iter(ids))
    original = matches[0][1].get("run_attempt")
    if type(original) is not int:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE,
                                 "native original job attempt unavailable", (check_url,))
    expected = {"id": job_id, "run_id": run_id, "head_sha": run["head_sha"], "run_attempt": original,
                "check_run_url": check_url, "run_url": run_url,
                "url": "https://" + API_HOST + PREFIX + "/actions/jobs/" + str(job_id)}
    for number, job in appearances:
        if job.get("id") != job_id:
            continue
        if type(job.get("run_attempt")) is not int:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE,
                                     "native original job attempt unavailable", (check_url,))
        if (not 1 <= original <= number <= current
                or any(job.get(field) != value for field, value in expected.items())):
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT,
                                     "contradictory native job/run/commit/attempt identity", (check_url,))
    if not any(number == original for number, _ in matches):
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE,
                                 "job absent from its original attempt collection", (check_url,))
    return original


def _read_checks(request, config, reader):
    native = reader.collection("checks", request.candidate_sha, key="check_runs")
    statuses = reader.collection("statuses", request.candidate_sha)
    runs = reader.collection("runs", request.candidate_sha, key="workflow_runs")
    if len(runs) >= 1000:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "workflow search completeness limit")
    latest, run_details, attempts = {}, {}, {}
    for item in runs:
        run = _object(reader.read("run", item["id"])[0], "run")
        if run.get("id") != item["id"] or run.get("head_sha") != request.candidate_sha:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "run/candidate mismatch")
        workflow_id = core.integer(run.get("workflow_id"), "workflow")
        number, attempt = core.integer(run.get("run_number"), "run number"), core.integer(run.get("run_attempt"), "attempt")
        run_details[run["id"]] = run
        if workflow_id not in latest or (number, run["id"]) > latest[workflow_id][:2]:
            latest[workflow_id] = (number, run["id"], attempt)
    accepted = {}
    for item in config["check_records"]:
        core.closed(item, CHECK_RECORD_FIELDS, "check record")
        if item["kind"] not in ("check", "status"):
            core.invalid("check kind")
        key = (item["kind"], core.integer(item["native_id"], "native id"))
        if key in accepted:
            core.invalid("duplicate accepted check record")
        core.oid(item["candidate_sha"])
        core.integer(item["app_id"], "check app")
        core.string(item["context"], "check context")
        core.parse_authority(item["authority"])
        if type(item["artifacts"]) is not list or not item["artifacts"]:
            core.invalid("accepted check artifacts required")
        for ref in item["artifacts"]:
            core.parse_evidence_ref(ref)
        accepted[key] = item
    evidence = []
    for kind, objects in (("check", native), ("status", statuses)):
        for item in objects:
            claim = accepted.get((kind, item["id"]))
            legacy = kind == "status"
            app = item.get("app", {}).get("id") if not legacy else (claim["app_id"] if claim else 0)
            context = item.get("context") if legacy else item.get("name")
            if type(context) is not str or type(app) is not int:
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "native check metadata absent")
            candidate = request.candidate_sha if legacy else item.get("head_sha")
            conclusion = item.get("state") if legacy else item.get("conclusion")
            status = "completed" if legacy and conclusion in ("success", "failure", "error") else (
                "pending" if legacy else item.get("status"))
            run_id = attempt = workflow_id = workflow_repo = executing_commit = executing_blob = workflow_path = None
            current_run_id = current_attempt = None
            event, superseded, provider = "NOT_APPLICABLE_EXTERNAL_APP", False, not legacy
            suite_id = None if legacy else item.get("check_suite", {}).get("id")
            binding_ok = bool(claim and claim["candidate_sha"] == candidate
                              and claim["app_id"] == app and claim["context"] == context)
            if app == 15368 and not legacy:
                associated = [run for run in run_details.values() if run.get("check_suite_id") == suite_id]
                if len(associated) == 1:
                    run = associated[0]
                    run_id, workflow_id = run["id"], run["workflow_id"]
                    attempt = _native_job_attempt(run, item, reader, attempts)
                    event, workflow_repo = run.get("event"), run.get("repository", {}).get("id")
                    current_run_id, current_attempt = latest[workflow_id][1:]
                    superseded = (run_id, attempt) != (current_run_id, current_attempt)
                    workflow = _object(reader.read("workflow", workflow_id)[0], "workflow")
                    if workflow.get("id") != workflow_id:
                        raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "workflow identity mismatch")
                    workflow_path = workflow.get("path")
                    executing_commit = run.get("head_sha")
                    binding_ok = binding_ok and workflow.get("state") == "active"
                    if claim:
                        binding_ok = binding_ok and (claim["workflow_id"], claim["run_id"], claim["run_attempt"],
                                                     claim["event"]) == (workflow_id, run_id, attempt, event)
                        content = core.parse_content(claim["workflow_content"])
                        binding_ok = binding_ok and content.path == workflow_path
                        authenticate_content(content, reader)
                        executing_commit, executing_blob = content.commit_sha, content.git_blob
                else:
                    binding_ok = False
            elif legacy:
                provider = False
                if claim and claim["legacy_app_provenance"] is not None:
                    ref = core.parse_authority(claim["legacy_app_provenance"])
                    _accepted(config, ref, reader, "legacy_app", {"native_id": item["id"], "app_id": app,
                              "candidate_sha": candidate, "context": context, "native_rule_accepts": True})
                    provider = True
            elif claim:
                binding_ok = binding_ok and all(claim[key] is None for key in (
                    "workflow_content", "workflow_id", "run_id", "run_attempt")) and (
                    claim["event"] == "NOT_APPLICABLE_EXTERNAL_APP")
            authority = None
            retained = True
            if claim and binding_ok:
                authority = core.parse_authority(claim["authority"])
                _accepted(config, authority, reader, "check", {
                    "native_id": item["id"], "candidate_sha": candidate, "app_id": app,
                    "context": context, "run_id": run_id, "run_attempt": attempt, "event": event,
                    "workflow_id": workflow_id, "workflow_path": workflow_path,
                    "executing_commit": executing_commit, "executing_blob": executing_blob})
                for ref in claim["artifacts"]:
                    _read_reference(ref, config, reader)
                retained = True
            native_satisfied = status == "completed" and conclusion in (
                ("success",) if legacy else ("success", "neutral", "skipped"))
            evidence.append(core.CheckEvidence(
                core.REPOSITORY_ID, candidate or "", app, context, item["id"],
                item.get("html_url") or item.get("target_url") or "", suite_id, workflow_repo, workflow_path,
                workflow_id, executing_commit, executing_blob, run_id, attempt, current_run_id, current_attempt,
                event, status or "unknown", conclusion, reader.clock.now(), authority, bool(binding_ok),
                native_satisfied, retained, legacy, provider, superseded,
                ("native:" + kind + ":" + str(item["id"]),)))
    return tuple(sorted(evidence, key=lambda item: (item.check_context, item.app_integration_id, item.native_id)))


def _selector_matches(pattern, full_ref, default_branch):
    if pattern == "~ALL":
        return True
    if pattern == "~DEFAULT_BRANCH":
        return full_ref == "refs/heads/" + default_branch
    if type(pattern) is not str or not pattern.startswith("refs/heads/"):
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "unsupported protection selector")
    # GitHub fnmatch's pathname behavior: '*' does not cross a slash.
    regex = re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
    if "[" in pattern or "{" in pattern or "\\" in pattern:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "selector semantics unavailable")
    return re.fullmatch(regex, full_ref) is not None


def _administration_snapshot(config, reader, destination):
    item = core.closed(config["administration_evidence"], ("authority", "content"), "administration evidence")
    reference = core.parse_content(item["content"])
    _accepted(config, core.parse_authority(item["authority"]), reader, "administration",
              {"content_sha256": reference.sha256, "read_only": True, "complete": True})
    raw = authenticate_content(reference, reader).raw
    data = core.closed(core.strict_json(raw, maximum=MAX_RESPONSE_BYTES),
                       ("repository_id", "observed_at", "complete", "reader_read_only", "destinations"),
                       "administration snapshot")
    if (data["repository_id"] != core.REPOSITORY_ID or data["complete"] is not True
            or data["reader_read_only"] is not True
            or not 0 <= (reader.clock.now() - core.utc(data["observed_at"])).total_seconds() <= core.LIFETIME_SECONDS):
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "administration snapshot not current/complete")
    rows = [row for row in data["destinations"] if row.get("destination") == destination]
    if len(rows) != 1:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "administration destination absent")
    core.closed(rows[0], ("destination", "rulesets", "legacy", "branch_rules", "branch", "default_branch"),
                "administration row")
    reader.records.append(core.EvidenceObject(reference.identity + ":administration", "ADMINISTRATION",
        core.REPOSITORY_ID, raw, core.utc(data["observed_at"]), True, "ACCEPTED_READ_ONLY_READER", destination))
    return rows[0]


def _rules_payload(destination, reader):
    repository = _object(reader.read("repository")[0], "repository")
    all_rules = reader.collection("rulesets")
    rulesets = []
    for rule in all_rules:
        full = _object(reader.read("ruleset", rule["id"])[0], "ruleset")
        if full.get("id") != rule["id"] or full.get("target") != "branch":
            if full.get("target") == "tag":
                continue
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "ruleset identity/target unavailable")
        selector = _object(full.get("conditions", {}).get("ref_name"), "rule selectors")
        includes, excludes = selector.get("include"), selector.get("exclude")
        if type(includes) is not list or type(excludes) is not list:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "rule selectors incomplete")
        full_ref = "refs/heads/" + _branch(destination)
        if (any(_selector_matches(item, full_ref, repository["default_branch"]) for item in includes)
                and not any(_selector_matches(item, full_ref, repository["default_branch"]) for item in excludes)):
            rulesets.append(full)
    branch = _object(reader.read("branch", destination)[0], "branch")
    legacy, _, _ = reader.read("protection", destination, missing_ok=True)
    active = reader.collection("branch_rules", destination)
    active_ids = {item.get("ruleset_id") for item in active}
    if active_ids != {item["id"] for item in rulesets if item.get("enforcement") == "active" and item.get("rules")}:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "applicable rule union inconsistent")
    if legacy is None and branch.get("protected") is True and not rulesets:
        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "legacy protection absence is unproven")
    return {"destination": destination, "rulesets": sorted(rulesets, key=lambda row: row["id"]),
            "legacy": legacy, "branch_rules": sorted(active, key=lambda row: core.canonical(row)),
            "branch": {"name": branch.get("name"), "protected": branch.get("protected")},
            "default_branch": repository.get("default_branch")}


def _read_rules(destination, config, reader):
    try:
        payload = _rules_payload(destination, reader)
    except core.DecisionError as exc:
        if exc.code != core.Result.STOP_MISSING_EVIDENCE or config["administration_evidence"] is None:
            raise
        payload = _administration_snapshot(config, reader, destination)
    digest = core.digest_bytes(core.canonical(payload))
    expected = [row["sha256"] for row in config["accepted_rule_digests"] if row["destination"] == destination]
    if expected != [digest]:
        raise core.DecisionError(core.Result.STOP_STALE_OID, "applicable protection identity changed or unaccepted")
    result = []
    for item in payload["rulesets"]:
        if (item.get("current_user_can_bypass") not in ("never", "always", "pull_requests_only")
                or type(item.get("bypass_actors")) is not list
                or type(item.get("rules")) is not list):
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "complete protection/bypass state unavailable")
        conditions = item["conditions"]["ref_name"]
        checks, strict, require_pr, methods, compatible = [], False, False, (), True
        for rule in item.get("rules", ()):
            kind, params = rule.get("type"), rule.get("parameters", {})
            if kind == "required_status_checks":
                strict = params.get("strict_required_status_checks_policy") is True
                for check in params.get("required_status_checks", ()):
                    app = check.get("integration_id")
                    if type(app) is not int:
                        raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "required provider attribution missing")
                    checks.append(core.RequiredCheck(core.string(check.get("context"), "required context"), app))
            elif kind == "pull_request":
                require_pr = True
                methods = tuple(params.get("allowed_merge_methods", ()))
                compatible = False
            elif kind == "update":
                compatible = False
            elif kind not in ("creation", "deletion", "non_fast_forward"):
                # Preserve an unknown additional protection instead of presuming it passes.
                compatible = None
        bypass = tuple(core.canonical(actor).decode().strip() for actor in item.get("bypass_actors", ()))
        result.append(core.RuleFact(destination, item["id"], item.get("source_type", "UNKNOWN"),
            item.get("enforcement", "UNKNOWN"), tuple(conditions["include"]), tuple(conditions["exclude"]),
            strict, tuple(checks), require_pr, methods, bypass,
            item.get("current_user_can_bypass") not in (None, "never"), True, compatible, digest))
    legacy = payload["legacy"]
    if legacy is not None:
        legacy = _object(legacy, "legacy protection")
        required = legacy.get("required_status_checks") or {}
        checks = []
        for item in required.get("checks", ()):
            if type(item.get("app_id")) is not int:
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "legacy check App provenance missing")
            checks.append(core.RequiredCheck(item["context"], item["app_id"]))
        if set(required.get("contexts", ())) - {item.context for item in checks}:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "legacy contexts have unbound providers")
        require_pr = legacy.get("required_pull_request_reviews") is not None
        lock = legacy.get("lock_branch")
        if type(lock) is not dict or type(lock.get("enabled")) is not bool or "restrictions" not in legacy:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "legacy lock/push restriction evidence unavailable")
        restrictions = legacy["restrictions"]
        restricted = restrictions is not None
        if restricted:
            if type(restrictions) is not dict or any(type(restrictions.get(key)) is not list
                                                    for key in ("users", "teams", "apps")):
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "legacy restriction actor evidence unavailable")
            for key in ("users", "teams", "apps"):
                actors = restrictions[key]
                if any(type(actor) is not dict or type(actor.get("id")) is not int or actor["id"] <= 0
                       for actor in actors) or len({actor["id"] for actor in actors}) != len(actors):
                    raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "legacy restriction actor identity unavailable")
        unknown = any(legacy.get(key, {}).get("enabled") is True for key in (
            "required_linear_history", "required_signatures", "required_conversation_resolution"))
        # No future writer identity is established by this observation context.
        # An actor allowlist therefore cannot prove compatibility. Empty lists
        # deny all actors; observer/admin access never grants transition rights.
        denies_all = restricted and not any(restrictions[key] for key in ("users", "teams", "apps"))
        compatible = False if lock["enabled"] or require_pr or denies_all else (None if restricted or unknown else True)
        result.append(core.RuleFact(destination, None, "LEGACY_BRANCH_PROTECTION", "active",
            ("refs/heads/" + _branch(destination),), (), required.get("strict") is True, tuple(checks),
            require_pr, (), (), False, True, compatible, digest))
    if not result:
        result.append(core.RuleFact(destination, None, "AUTHENTICATED_EMPTY_PROTECTION_UNION", "active",
            ("refs/heads/" + _branch(destination),), (), False, (), False, (), (), False, True, True, digest))
    return tuple(result), digest


REGISTER_IDENTITIES = {
    7377641808: (19019, "b7aacdb232ccf1bc94e512f8f948751810ddeb180565b9eb721b6bb8f35633c3"),
    7378763181: (21745, "1b8562a33f09b4dc5c05a6d19cf1209dde625c47f86108f7a5eb49afa25ece4a"),
    7379945213: (7682, "23315ca80c50f6d4b4de16236da2d0be9ebc452384a92f124cee997a7d0d9b49"),
}


def _read_obligations(config, reader, request):
    if request.path == "B":
        refs = [core.parse_evidence_ref(value) for value in config["policy_refs"]]
        for identifier, identity in REGISTER_IDENTITIES.items():
            found = [ref for ref in refs if isinstance(ref, core.AuthorityRef)
                     and ref.issue_number == 85 and ref.comment_id_or_issue_body_id == identifier]
            if len(found) != 1 or (found[0].utf8_bytes, found[0].sha256) != identity:
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "controlling BG-06 register/overlay absent")
            _accepted(config, found[0], reader)
    result = []
    for record in config["obligation_records"]:
        core.closed(record, ("disposition", "satisfied", "direct_applicability", "authority"), "obligation record")
        data = core.closed(record["disposition"], tuple(field.name for field in
                           core.dataclasses.fields(core.ObligationDisposition)), "dependency-admission fields")
        for key in data:
            if key == "controlling_remote_issue":
                core.integer(data[key], key)
            elif key != "classification":
                core.string(data[key], key)
        try:
            classification = core.ObligationClass(data["classification"])
        except ValueError:
            core.invalid("obligation classification")
        if record["satisfied"] is not None and type(record["satisfied"]) is not bool:
            core.invalid("obligation satisfaction")
        if type(record["direct_applicability"]) is not bool:
            core.invalid("obligation applicability")
        authority_ref = core.parse_authority(record["authority"])
        if record["direct_applicability"] and authority_ref.issue_number != data["controlling_remote_issue"]:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "current obligation lacks its own controlling authority")
        fact = _accepted(config, authority_ref, reader, "obligation",
                         {"obligation": data["obligation"], "candidate_sha": request.candidate_sha,
                          "classification": classification.value, "direct_applicability": record["direct_applicability"],
                          "satisfied": record["satisfied"]})
        result.append(core.ObligationEvidence(core.ObligationDisposition(
            **{**data, "classification": classification}), record["satisfied"], record["direct_applicability"], fact))
    return tuple(result)


def _read_dependencies(config, reader, request):
    if request.path != "B":
        return ()
    result = []
    for issue, chain_ids in core.DEPENDENCY_CHAINS:
        records = [item for item in config["dependency_records"] if item.get("issue") == issue]
        if len(records) != 1:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, f"Issue #{issue} independent chain absent")
        record = core.closed(records[0], ("issue", "chain", "applicable", "delivery_sha", "delivery_tree",
                              "tested_sha", "tested_tree", "delivery_binding"), "dependency record")
        refs = tuple(core.parse_authority(value) for value in record["chain"])
        if (tuple(ref.comment_id_or_issue_body_id for ref in refs) != chain_ids
                or any(ref.issue_number != issue for ref in refs)):
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "independent dependency chain mismatch")
        facts = tuple(_accepted(config, ref, reader, "dependency", {
            "issue": issue, "candidate_sha": request.candidate_sha,
            "candidate_tree": request.source_acceptance.candidate_tree,
            "applicable": True, "technical_scope_accepted": True}) for ref in refs)
        if type(record["applicable"]) is not bool:
            core.invalid("dependency applicability")
        delivery = None
        if record["delivery_binding"] is not None:
            delivery = _accepted(config, core.parse_authority(record["delivery_binding"]), reader, "delivery",
                {"candidate_sha": request.candidate_sha, "candidate_tree": request.source_acceptance.candidate_tree,
                 "tested_sha": record["tested_sha"], "tested_tree": record["tested_tree"],
                 "issue": issue, "applicable": record["applicable"]})
        for key in ("delivery_sha", "delivery_tree", "tested_sha", "tested_tree"):
            if record[key] is not None:
                core.oid(record[key])
        result.append(core.DependencyAcceptance(issue, facts, record["applicable"], record["delivery_sha"],
            record["delivery_tree"], record["tested_sha"], record["tested_tree"], delivery))
    return tuple(result)


def _semantic(value):
    data = core.document(value)
    def strip(item):
        if isinstance(item, dict):
            return {key: strip(val) for key, val in item.items()
                    if key not in ("observation_time", "observed_at", "evidence_refs")}
        if isinstance(item, list):
            return [strip(val) for val in item]
        return item
    return core.digest_bytes(core.canonical(strip(data)))


def collect_observation(request, binding, read_client, clock) -> core.EvidenceSnapshot:
    reader = read_client
    if (binding.observer_capability.state != core.Predicate.PASS
            or binding.acceptance.verdict.state != core.Predicate.PASS
            or binding.requestor.verdict.state != core.Predicate.PASS
            or binding.release != request.controller_acceptance.release
            or core.digest_bytes(binding.configuration_raw) != binding.release.configuration_sha256):
        raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE,
                                 "live collection requires an authenticated confined observer")
    config = core.strict_json(binding.configuration_raw, maximum=8 * 1024 * 1024)
    started = clock.now()
    failures, unknowns, revalidations, governing = [], [], [], []
    role_verdicts = {"future_permission": [], "exact_before": []}
    def acquire(label, function, destination=None):
        try:
            return function()
        except core.DecisionError as exc:
            failures.append(core.ReadFailure(exc.code, exc.reason, label, destination, exc.evidence_refs))
        except (OSError, KeyError, TypeError, ValueError, AttributeError, IndexError, UnicodeError, RecursionError):
            failures.append(core.ReadFailure(core.Result.STOP_MISSING_EVIDENCE,
                                            "native evidence structure incomplete", label, destination))
        unknowns.append(label + (":" + destination if destination else ""))
        return None

    def authority_state():
        return _read_source(request, config, reader, include_artifacts=False)

    def source_evidence_state():
        acceptance = _read_source(request, config, reader)
        for ref in (*config["policy_refs"], *(core.document(item) for item in request.evidence_refs)):
            _read_reference(ref, config, reader)
        return acceptance

    def controller_state():
        expected = {"controller": (request.controller_acceptance.authority, _controller_bindings(binding.release)),
                    "request": (binding.requestor.reference, _request_bindings(request))}
        resolutions = [core.strict_json(item.raw) for item in binding.configuration_evidence
                       if item.kind == "EFFECTIVE_AUTHORITY_RESOLUTION"]
        for role, (reference, bindings) in expected.items():
            matches = [item for item in resolutions if item.get("role") == role]
            if len(matches) != 1:
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "effective bootstrap resolution absent")
            item = matches[0]
            if core.parse_authority(item["reference"]) != reference or item["bindings"] != bindings:
                raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "bootstrap resolution changed")
            _effective_authority(reference, core.parse_authority(item["readback"]), role, bindings, reader)
        local = []
        root = Path(config["release_root"])
        for entry in binding.release.executables:
            raw = (root / entry.path).read_bytes()
            if (len(raw), core.digest_bytes(raw), core.git_blob(raw)) != (
                    entry.utf8_bytes, entry.sha256, entry.git_blob):
                raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "controller content drift")
            local.append(entry)
        # Current comment inventories expose any new conflicting/revoking authority.
        issues = sorted({request.controller_acceptance.authority.issue_number,
                         binding.requestor.reference.issue_number})
        return (tuple(local), tuple((number, _claim_inventory(reader.collection("comments", number)))
                                     for number in issues))

    def capability_state():
        reader.credential.validate(clock.now())
        fact = _accepted(config, reader.credential.issuance_authority, reader, "capability")
        if any(os.environ.get(key) for key in PRIVILEGED_ENV):
            raise core.DecisionError(core.Result.STOP_PERMISSION_BOUNDARY_UNAVAILABLE, "ambient credential appeared")
        return fact

    def concurrency_state():
        active = []
        for record in config["authority_records"]:
            if record["role"] != "concurrent_operation":
                continue
            reference = core.parse_authority(record["reference"])
            _accepted(config, reference, reader, "concurrent_operation")
            destination = _branch(record["bindings"]["destination"])
            if type(record["bindings"]["active"]) is not bool:
                core.invalid("concurrent operation activity")
            if record["bindings"]["active"]:
                active.append(destination)
        return tuple(sorted(active))

    def pr_state():
        prs = reader.collection("pulls")
        for item in prs:
            if (item.get("state") != "open" or item.get("base", {}).get("repo", {}).get("id") != core.REPOSITORY_ID
                    or type(item.get("draft")) is not bool or type(item.get("number")) is not int):
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "PR association unavailable")
        return tuple(sorted((item["number"], item["base"]["ref"], item["draft"],
                             item.get("head", {}).get("sha"), item.get("updated_at")) for item in prs))

    def role_state(role):
        try:
            initial = [item for item in binding.configuration_evidence
                       if item.kind == "INDEPENDENT_ROLE_STATE" and item.native_association == role]
            if len(initial) != 1 or not initial[0].complete:
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE,
                                         "original independent role identity unavailable: " + role)
            function = _permission_verdict if role == "future_permission" else _mechanism_verdict
            verdict = function(config[role], config, reader)
            current = reader.records[-1]
            if current.kind != "INDEPENDENT_ROLE_STATE" or current.native_association != role:
                raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "current role identity unavailable")
            if current.raw != initial[0].raw:
                raise core.DecisionError(core.Result.STOP_STALE_OID,
                                         "independent role authority changed: " + role,
                                         (initial[0].identity, current.identity))
        except core.DecisionError as exc:
            role_verdicts[role].append(core.failed(exc.code, exc.reason, exc.evidence_refs))
            raise
        except (OSError, KeyError, TypeError, ValueError, AttributeError, IndexError, UnicodeError, RecursionError):
            verdict = core.failed(core.Result.STOP_MISSING_EVIDENCE, "independent role evidence incomplete: " + role)
            role_verdicts[role].append(verdict)
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, verdict.reason) from None
        role_verdicts[role].append(verdict)
        # Bytes retain reference observation timestamps, role and full inventory
        # identity; _semantic must not strip fields inside an authority document.
        return current.raw

    source = acquire("source", lambda: _read_ref(request.source_ref, reader))
    authority = acquire("authority", authority_state)
    source_evidence = acquire("source_evidence", source_evidence_state)
    controller = acquire("controller", controller_state)
    capability = acquire("capability", capability_state)
    role_cache = {}
    def role_once(role, phase):
        key = (role, phase)
        if key not in role_cache:
            try:
                value = role_state(role)
                role_cache[key] = (value, clock.now())
            except core.DecisionError as exc:
                role_cache[key] = (exc, None)
        value, _ = role_cache[key]
        if isinstance(value, core.DecisionError):
            raise value
        return value

    destinations = []
    for target in request.destinations:
        fact = acquire("ref:" + target, lambda target=target: _read_ref("refs/heads/" + target, reader), target)
        destinations.append((target, fact))
    role_groups = []
    for target, fact in destinations:
        authenticated_equal = (request.before(target) == request.candidate_sha
            and source is not None and source.full_ref == request.source_ref
            and source.commit_oid == request.candidate_sha and source.tree_oid == request.source_acceptance.candidate_tree
            and fact is not None and fact.full_ref == "refs/heads/" + target
            and fact.commit_oid == request.candidate_sha
            and authority is not None and authority.verdict.state == core.Predicate.PASS
            and authority.reference == request.source_acceptance.authority
            and authority.candidate_sha == request.candidate_sha
            and authority.candidate_tree == request.source_acceptance.candidate_tree)
        if authenticated_equal:
            continue
        for role in role_verdicts:
            initial = acquire(role, lambda role=role: role_once(role, "initial"), target)
            role_groups.append((role, initial, lambda role=role: role_once(role, "final"), target))
    checks = acquire("checks", lambda: _read_checks(request, config, reader))
    obligations = acquire("obligations", lambda: _read_obligations(config, reader, request))
    dependencies = acquire("dependencies", lambda: _read_dependencies(config, reader, request))
    concurrent = acquire("concurrent_operations", concurrency_state)
    prs = acquire("prs", pr_state) if request.path == "A" else ()
    source_rules = acquire("source_rules", lambda: _read_rules(request.source_ref, config, reader))
    graphs, rules, rule_complete, target_rule_states = [], [], [], {}
    if source_rules:
        rules.extend(source_rules[0])
    for target, fact in destinations:
        graph = acquire("ancestry", lambda target=target: _read_graph(
            request.before(target), request.candidate_sha, reader), target)
        graphs.append((target, graph))
        state = acquire("rules:" + target, lambda target=target: _read_rules(target, config, reader), target)
        target_rule_states[target] = state
        if state:
            rules.extend(state[0])
        rule_complete.append((target, state is not None and source_rules is not None))
    # Final rereads are fresh reads of every governing group. Their old timestamps
    # are never renewed. The entire snapshot remains bounded by its oldest read.
    groups = [
        ("source", source, lambda: _read_ref(request.source_ref, reader), None),
        ("authority", authority, authority_state, None),
        ("source_evidence", source_evidence, source_evidence_state, None),
        ("controller", controller, controller_state, None),
        ("capability", capability, capability_state, None),
        ("checks", checks, lambda: _read_checks(request, config, reader), None),
        ("obligations", obligations, lambda: _read_obligations(config, reader, request), None),
        ("dependencies", dependencies, lambda: _read_dependencies(config, reader, request), None),
        ("concurrent_operations", concurrent, concurrency_state, None),
        ("source_rules", source_rules, lambda: _read_rules(request.source_ref, config, reader), None),
    ]
    if request.path == "A":
        groups.append(("prs", prs, pr_state, None))
    after = []
    for target, fact in destinations:
        groups.append(("rules:" + target, target_rule_states[target],
                       lambda target=target: _read_rules(target, config, reader), target))
        groups.append(("ref:" + target, fact,
                       lambda target=target: _read_ref("refs/heads/" + target, reader), target))
    groups.extend(role_groups)
    for label, initial, function, target in groups:
        final = acquire(label + ":final", function, target)
        initial_digest = _semantic(initial)
        final_digest = _semantic(final) if final is not None else None
        observed_at = (role_cache[(label, "final")][1] if label in role_verdicts
                       else clock.now()) if final is not None else None
        revalidations.append(core.Revalidation(label, initial_digest, final_digest, observed_at, target))
        governing.append((label + ":" + target if label in role_verdicts and target else label, initial_digest))
        if label.startswith("ref:"):
            after.append((target, final))
    completed = clock.now()
    all_evidence = tuple(binding.configuration_evidence) + tuple(reader.records)
    oldest = min((item.observed_at for item in all_evidence), default=started)
    oldest = min(oldest, started, reader.started_at)
    open_prs = tuple((target, None if prs is None else tuple(
        row[0] for row in prs if row[1] == target)) for target in request.destinations)
    if role_groups:
        binding = replace(binding,
            future_permission_boundary=core.combine(tuple(role_verdicts["future_permission"]),
                                                     "independent permission authority revalidated"),
            exact_before_mechanism=core.combine(tuple(role_verdicts["exact_before"]),
                                                "independent exact-before authority revalidated"))
    return core.EvidenceSnapshot(
        binding, started, completed, oldest, oldest + timedelta(seconds=core.LIFETIME_SECONDS),
        source, tuple(destinations), authority, tuple(graphs), checks or (), checks is not None,
        tuple(rules), tuple(rule_complete), open_prs, concurrent or (), obligations or (), dependencies or (),
        tuple(revalidations), tuple(after), tuple(governing), all_evidence, tuple(failures), tuple(unknowns))


class ObservationReportStore:
    """Append-only request records. The durable A1 store must already exist.

    Independent claim and sealed-record files make torn writes or loss of either
    record detectable. No overwrite, mutation lock, or operation-consumption
    service is implemented. A1 must establish the external append-only storage
    boundary; software alone cannot prove durability against its administrator.
    """
    def __init__(self, root: Path | str, configuration_sha256: str):
        self.root = Path(root)
        self.configuration_sha256 = core.sha256(configuration_sha256)
        if not self.root.is_absolute() or self.root.is_symlink() or not self.root.is_dir():
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "durable report root unavailable")
        marker = self.root / "store.json"
        try:
            data = core.closed(core.strict_json(marker.read_bytes()),
                               ("schema", "repository_id", "configuration_sha256"), "store anchor")
        except (OSError, core.DecisionError):
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "report store anchor lost/corrupt") from None
        if data != {"schema": "ieltmps.bg.observation-store.v1", "repository_id": core.REPOSITORY_ID,
                    "configuration_sha256": configuration_sha256}:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "report store authority mismatch")

    def _paths(self, transaction_id, request_id):
        core.identifier(transaction_id, "transaction_id")
        core.identifier(request_id, "request_id")
        key = core.digest_bytes(core.canonical([transaction_id, request_id]))
        return self.root / (key + ".claim"), self.root / (key + ".json")

    def lookup(self, transaction_id, request_id) -> core.SealedReport | None:
        claim, record = self._paths(transaction_id, request_id)
        if not claim.exists() and not record.exists():
            return None
        try:
            if claim.is_symlink() or record.is_symlink():
                raise ValueError("alias")
            claim_raw, raw = claim.read_bytes(), record.read_bytes()
            meta = core.closed(core.strict_json(claim_raw), ("transaction_id", "request_id", "request_sha256",
                               "configuration_sha256", "report_identity"), "request claim")
            envelope = core.closed(core.strict_json(raw, maximum=96 * 1024 * 1024),
                                   ("claim_sha256", "report_base64"), "sealed record")
            if envelope["claim_sha256"] != core.digest_bytes(claim_raw):
                raise ValueError("claim mismatch")
            report_raw = base64.b64decode(envelope["report_base64"], validate=True)
            identity = core.seal_report(report_raw)
            report = core.strict_json(report_raw, maximum=64 * 1024 * 1024)
            if (core.document(identity) != meta["report_identity"]
                    or (meta["transaction_id"], meta["request_id"], meta["configuration_sha256"]) != (
                        transaction_id, request_id, self.configuration_sha256)
                    or (report["transaction_id"], report["request_id"], report["request_sha256"]) != (
                        transaction_id, request_id, meta["request_sha256"])
                    or core.canonical(meta) != claim_raw or core.canonical(envelope) != raw):
                raise ValueError("record identity mismatch")
            return core.SealedReport(transaction_id, request_id, meta["request_sha256"], report_raw, identity)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, core.DecisionError):
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "request record lost, torn or corrupt") from None

    @staticmethod
    def _create(path, raw):
        with path.open("xb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())

    def append(self, sealed_report: core.SealedReport) -> core.SealedReport:
        identity = core.seal_report(sealed_report.report_bytes)
        if identity != sealed_report.identity:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "sealed report identity mismatch")
        report = core.strict_json(sealed_report.report_bytes, maximum=64 * 1024 * 1024)
        if (report["transaction_id"], report["request_id"], report["request_sha256"]) != (
                sealed_report.transaction_id, sealed_report.request_id, sealed_report.request_sha256):
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "report/request association mismatch")
        claim, record = self._paths(sealed_report.transaction_id, sealed_report.request_id)
        raw_claim = core.canonical({
            "transaction_id": sealed_report.transaction_id, "request_id": sealed_report.request_id,
            "request_sha256": sealed_report.request_sha256, "configuration_sha256": self.configuration_sha256,
            "report_identity": core.document(identity)})
        raw_record = core.canonical({"claim_sha256": core.digest_bytes(raw_claim),
                                     "report_base64": base64.b64encode(sealed_report.report_bytes).decode("ascii")})
        try:
            self._create(claim, raw_claim)
            self._create(record, raw_record)
        except OSError:
            # A partial exclusive creation stays visible and blocks replay/new
            # collection for this key; it is never erased or silently retried.
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "exclusive report persistence failed") from None
        reread = self.lookup(sealed_report.transaction_id, sealed_report.request_id)
        if reread != sealed_report:
            raise core.DecisionError(core.Result.STOP_MISSING_EVIDENCE, "sealed report readback failed")
        return reread


def observe(request, binding, reader, clock, store, evaluator):
    replay = store.lookup(request.transaction_id, request.request_id)
    request_sha = core.digest_bytes(core.canonical(core.request_document(request)))
    if replay is not None:
        if replay.request_sha256 != request_sha:
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "request key reused with different input")
        return replay
    snapshot = collect_observation(request, binding, reader, clock)
    report = evaluator(request, snapshot)
    raw = core.serialize_report(report)
    sealed = core.SealedReport(request.transaction_id, request.request_id, request_sha, raw, core.seal_report(raw))
    return store.append(sealed)


def observation_cli(expected_event, evaluator, argv=None) -> int:
    parser = argparse.ArgumentParser(description="Authenticated read-only BG eligibility observation", allow_abbrev=False)
    parser.add_argument("--request", required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--report-dir", required=True)
    args = parser.parse_args(argv)
    try:
        request = core.parse_request(Path(args.request).read_bytes(), expected_event)
        context = parse_context(Path(args.context).read_bytes())
        root = _local_release(context, request)
        _external(args.request, root)
        _external(args.context, root)
        report_root = _external(args.report_dir, root, directory=True)
        if report_root != Path(context["configuration"]["report_root"]).resolve(strict=True):
            raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "unaccepted report root")
        store = ObservationReportStore(report_root, request.controller_acceptance.release.configuration_sha256)
        replay = store.lookup(request.transaction_id, request.request_id)
        request_sha = core.digest_bytes(core.canonical(core.request_document(request)))
        if replay:
            if replay.request_sha256 != request_sha:
                raise core.DecisionError(core.Result.STOP_AUTHORITY_CONFLICT, "request key input conflict")
            sealed = replay
        else:
            clock = SystemClock()
            reader = ReadClient(credential_from_context(context, clock), clock)
            binding = authenticate_context(context, request, reader)
            sealed = observe(request, binding, reader, clock, store, evaluator)
        sys.stdout.buffer.write(sealed.report_bytes)
        sys.stdout.buffer.flush()
        result = core.strict_json(sealed.report_bytes, maximum=64 * 1024 * 1024)["primary_result"]
        return 0 if result in ("ELIGIBLE", "NO_OP") else 1
    except (OSError, core.DecisionError, KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError) as exc:
        # Never expose raw HTTP bodies, local secret paths, token headers or
        # exception diagnostics. No sealed report means no completed dry run.
        code = exc.code.value if isinstance(exc, core.DecisionError) else "STOP_MISSING_EVIDENCE"
        sys.stderr.write(code + ": no valid sealed observation report\n")
        return 2

