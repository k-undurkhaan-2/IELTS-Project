# Branch governance

This is the canonical subject document for branch roles, integration topology,
and baseline refresh. It records the established persistent-domain architecture
and defines policy for the active preview channel and local workspaces. Policy
definition does not activate a remote ref, configure protection, implement
automation, create a workspace, or authorize deployment.
[CONTRIBUTING.md](../CONTRIBUTING.md) remains the public contribution entry
point. Use this document together with the relevant issue and maintainer
authority when choosing a contribution target.

## Persistent authority branches

There are exactly six active **persistent authority branches**:

| Branch | Role |
| --- | --- |
| `main` | Canonical integrated repository baseline. |
| `dev/current-mainline` | Central continuous cross-domain integration authority. |
| `ci/master` | CI, CI trust contract, and workflow/validator authority. |
| `docs/master` | General documentation and governance authority. |
| `ui/master` | Production Web UI and browser interaction authority. |
| `security/server-security` | Server-security and protected-resource-boundary authority. |

There are exactly four peer subject domains: `docs/master`, `ui/master`, `ci/master`, and
`security/server-security`. Neither a branch prefix nor the existence of a
remote branch establishes active authority.

### Long-lived non-authoritative channels

`LONG_LIVED_NON_AUTHORITATIVE_CHANNEL` is a separate ref class. The active
`deploy/preview` belongs to this class; it is not a fifth peer subject domain,
a development authority, a canonical branch, or a production branch. A
long-lived channel does not increase the six-branch authority count.
Historical retained refs are a separate classification again.

## Authority follows subject matter

Domain authority is determined by subject matter, not merely by filesystem
path. For example, `docs/CI_POLICY.md` remains CI-subject material even though
it is under `docs/`. Security-sensitive policy and server-authentication
semantics are not automatically Documentation-domain work merely because the
changed file is Markdown.

Cross-domain changes require explicit coordination among the affected domain
owners. Do not use a documentation path or file extension to bypass the
authority responsible for the subject.

## Integration and contribution targets

The canonical maintainer integration topology is:

```text
codex/{task}
    -> appropriate persistent domain head
    -> dev/current-mainline
    -> main
```

`codex/*` denotes temporary maintainer implementation branches, not persistent
authority. External contributors are not required to use the `codex/*`
namespace; their PR base must still follow the contribution rules.

Ordinary work starts from and targets the current head of the appropriate
persistent domain. Direct PRs to `dev/current-mainline` are reserved for
explicitly authorized integration or explicitly coordinated work whose
authority cannot correctly reside in a single existing domain. Routine PRs
must not target `main`. Merge and subsequent promotion require their own
maintainer authority; a successful check or domain merge does not authorize
the next step.

### Peer domains do not integrate laterally

Routine lateral merges between peer domains are prohibited. Flows such as
`docs/master -> ui/master`, `ui/master -> security/server-security`, and
`ci/master -> docs/master` are not the integration model. Cross-domain
integration belongs to `dev/current-mainline`.

## Continuous dev integration and blocking obligations

The role of `dev/current-mainline` is
`CENTRAL_CONTINUOUS_CROSS_DOMAIN_INTEGRATION_AUTHORITY`. Its current head is not
automatically deployment-ready, preview-ready, main-ready, or release-ready.

A dev state may be classified as `PARTIAL_INTEGRATION` when all of these hold:

```yaml
domain_change_integrated: true
related_cross_domain_followup_pending: true
blocking_obligation_explicitly_tracked: true
required_dev_checks_pass: true
```

This is a valid integration state provided required integration validation
passes and the sequential state is technically valid and safe under the atomic
threshold below. It is not automatically an eligible deployment or promotion
state.

A `BLOCKING_INTEGRATION_OBLIGATION` is an explicitly tracked cross-domain
follow-up that must be satisfied before the affected dev state can become
eligible for preview, main promotion, or deployment. Record the affected change
and dev state, the responsible subject authority, the required follow-up, and
the evidence needed to close the obligation. Domain acceptance alone does not
close a pending dev convergence obligation. Close it only after the required
follow-up has integrated and its acceptance evidence is recorded.

While the blocking-obligation count is greater than zero:

```yaml
preview_eligible: false
main_promotion_eligible: false
deployment_eligible: false
dev_integration_valid: true # Only if required integration validation passes.
```

Zero obligations is necessary, but does not replace validation or separately
granted promotion, release, or deployment authority.

### Sequential follow-up is the normal option

Cross-domain follow-up does not automatically require atomic integration.
Examples include a UI change plus a README update, security behavior plus a
runbook update, or backend behavior plus general documentation. Subject
authority and required validation still apply to each change.

The normal sequence may be:

```text
Domain A -> dev/current-mainline, with a blocking obligation recorded
Domain B -> dev/current-mainline, then close the satisfied obligation
```

The obligation must be explicit when the partial integration is accepted;
there must be no untracked interval of apparent promotion eligibility.

### Exceptional coordinated atomic integration

Coordinated atomic integration should be required only where sequential
integration would make dev technically invalid or materially unsafe. Technical
triggers include:

- Required CI fails.
- The repository cannot build or the runtime becomes unusable.
- A schema or migration and its consumer must switch together.
- API compatibility is broken.
- Security protection actually regresses.
- A repository contract explicitly requires an atomic transition.

Documentation lag by itself is not automatically a technical atomicity
condition. A blocking obligation cannot waive a required check or make an
unsafe intermediate state acceptable. Necessary atomic work still requires
explicit coordination and integration authority.

### U03 and Issue #64 policy transition

The earlier general `COORDINATED_ATOMIC_DEV_INTEGRATION` recommendation for
Security U03 plus Docs [Issue #64](https://github.com/k-undurkhaan-2/IELTS-Project/issues/64)
is superseded **as the default policy direction before execution**. The
proposed atomic integration branch was never created and remains unexecuted.
The preflight itself is not invalidated: its Git and topology findings, and
all historical evidence, remain evidence. The changed conclusion is governance
interpretation: partial dev integration may be valid when explicitly blocked
from preview, main promotion, and deployment.

The pre-execution amendment recorded Issue #64 as open with cross-domain
convergence pending; it did not modify or reclassify the issue, integrate
Security or Docs into dev, create an integration candidate, or close the
obligation. Subsequent acceptance and closure retain their exact historical
scope. The later #64/#79 evidence and current operation-specific obligations
are reconciled under [Interim independently governed manual operations](#interim-independently-governed-manual-operations).

## Experimental preview channel

The active channel has this policy definition:

```yaml
branch: deploy/preview
ref_class: LONG_LIVED_NON_AUTHORITATIVE_CHANNEL
role: LONG_LIVED_NON_AUTHORITATIVE_EXPERIMENTAL_DEPLOYMENT_CHANNEL
development_authority: none
subject_authority: none
production_authority: false
activation: COMPLETE
```

The protected remote ref is active, and the Preview Deployment Channel
ruleset is configured and active. Remote topology activation is complete;
it does not constitute deployment. The only normal source is an eligible exact
`dev/current-mainline` SHA:

```text
eligible dev/current-mainline SHA -> deploy/preview
```

Normal flows from `codex/{task}` or a domain directly to `deploy/preview` are
prohibited. Reverse flows from `deploy/preview` to a domain,
`dev/current-mainline`, or `main` are prohibited. Preview is a side deployment
channel; it is not an intermediate step in canonical source promotion.

Minimum preview eligibility is:

```yaml
source:
  branch: dev/current-mainline
blocking_integration_obligations:
  count: 0
required_integration_validation: PASS
preview_promotion_authority: separately_granted
```

Eligibility and validation must refer to the exact source SHA selected for
promotion. Future automation remains `CI_DOMAIN_FOLLOWUP`; the registered
manual route must already satisfy all applicable native Required Checks and
engineering validation under [Interim independently governed manual operations](#interim-independently-governed-manual-operations).
Passing these policy conditions does not itself authorize deployment.

### Persistent local preview workspace

`deploy/preview` has a persistent local workspace with role
`PERSISTENT_DEPLOYMENT_WORKSPACE`. It serves deployment,
not development. The workspace tracks only `origin/deploy/preview`. Its normal
synchronization is:

```sh
git fetch origin
git switch deploy/preview
git merge --ff-only origin/deploy/preview
```

An equivalent `pull --ff-only` is allowed. Before deployment require
`HEAD == origin/deploy/preview` after fetching, and a clean tracked worktree.
If synchronization cannot fast-forward, stop and require explicit workspace
reconciliation; do not automatically merge divergent history, rebase, run
`reset --hard`, or discard commits.

Within this workspace, prohibit tracked-source feature edits and bug fixes,
normal development commits, task branches originating from preview,
development merges, rebases for feature work, preview-only source patches, and
reverse promotion into dev or a domain. A defect detected in preview follows:

```text
detect in preview
    -> return to the correct subject domain
    -> domain implementation
    -> dev integration
    -> new eligible preview promotion
```

The filesystem is not completely read-only. Tracked repository content must
not receive development mutations or development commits. Deployment tooling
may write runtime state such as build outputs, CLI caches, temporary deployment
packages, local logs, deployment receipts, and Docker exports. Such state must
be ignored, external, temporary, or otherwise excluded from tracked source;
it must not leave tracked repository content modified. Deployment secrets
must not become Git-tracked repository content. Full secret-delivery
architecture is outside this amendment.

## Canonical domain baseline refresh

The default persistent-domain refresh source is `main`:

```text
main -> docs/master
main -> ui/master
main -> ci/master
main -> security/server-security
```

Refresh imports an accepted canonical baseline under separately granted
authority. It is distinct from development integration and preview promotion.
Routine `dev/current-mainline -> domain` refresh is prohibited and not required;
a domain being behind dev is not itself a defect. An exceptional baseline
dependency on dev requires separate explicit authorization because dev may
legally contain partial integration state.

### Future conditional automation

Automatic `main -> domain` refresh is future policy, not an implemented
workflow. Minimum eligibility requires all of these conditions:

```yaml
source: main
target_domain_head_is_ancestor_of_main: true
open_conflicting_PR_targeting_domain: false
concurrent_refresh: false
source_main_state:
  accepted: true
```

At minimum, any open PR targeting the domain prevents or defers automated
refresh, conservatively satisfying the conflicting-PR condition. Open-PR
detection does not prove the absence of unpublished local work; future
implementation may introduce stronger activity signals. Eligibility must be
rechecked against the actual source and target heads before applying a
fast-forward refresh; a concurrent change requires a new preflight.

If the domain head is not an ancestor of the selected accepted `main` head,
automatic refresh is prohibited. Return the manual classification
`DOMAIN_HAS_UNPROMOTED_OR_DIVERGED_HISTORY`. Divergence requires manual preflight;
automation must never resolve it by force push, reset, automatic rebase,
automatic conflict resolution, automatic merging of domain-only history, or
dropping domain commits.

A schedule means a **periodic eligibility check**, not periodic unconditional
synchronization. A future implementation may check daily and/or allow manual
dispatch. No refresh is required when eligibility is false or no new canonical
baseline exists. This document does not create a schedule or workflow.

No ruleset bypass is authorized for automation. The sole manual exception is
the human Main-to-domain PR-requirement exception defined in
[Interim independently governed manual operations](#interim-independently-governed-manual-operations).
Any future automation identity privileges require separate authorization,
least privilege, an auditable record, and a scope bounded to baseline refresh.
Future CI implementation belongs to `ci/master`; repository configuration
remains separately governed.

## Interim independently governed manual operations

This section gives effect, upon separately accepted Documentation publication, to
[Umbrella-v1.3 Sections 4-6](https://github.com/k-undurkhaan-2/IELTS-Project/issues/81#issuecomment-7581357443),
[IG-S2 indefinite deferral](https://github.com/k-undurkhaan-2/IELTS-Project/issues/81#issuecomment-7582154542)
and the [IG-S3B registrations](https://github.com/k-undurkhaan-2/IELTS-Project/issues/81#issuecomment-7588276081).
The exact canonical `manual-contracts-v1` is the 13,457-byte UTF-8 artifact in
[Issue #122, Canonical manual operation contract](https://github.com/k-undurkhaan-2/IELTS-Project/issues/122),
SHA-256 `e580f859d9ba8bb6a6ef7a523faabd13c037785193877ba562f7340a420682ba`.
Its C1/C2/C3/C5 govern manual refresh; C1/C2/C4/C5 govern the separately registered
[manual Preview workstream #123](https://github.com/k-undurkhaan-2/IELTS-Project/issues/123).
Those complete clauses remain mandatory. For C3 only, apply the separately
approved, registered and canonically delivered C3-SECURITY-EVIDENCE-REUSE-v1.1
applicability overlay, with its authenticated #81/#122 authority and #130 scope
binding, when its operational-effectiveness conditions are met. This section
supplies no standing execution permission and does not replace the exact base
contract or authorize an operation.

While BG automation and its dependent completion nodes are indefinitely deferred under the effective Umbrella-v1.3 amendment, independently registered manual operations may proceed under their own exact contracts and per-operation Maintainer approvals. They do not execute or satisfy deferred BG nodes. Normal task -> subject domain -> dev/current-mainline -> main development and promotion remain unchanged.

Manual canonical refresh is limited to accepted exact main -> docs/master, ui/master, ci/master or security/server-security, and only where the existing domain head is an ancestor of the accepted Main SHA. Open target PRs and relevant conflicting workspace/operation activity stop admission. Divergence stops refresh and belongs to separately governed integration or reconciliation.

The existing no-bypass policy continues for automation. Manual exact descendant-only refresh may reuse independently accepted security evidence covering the unchanged exact Main candidate, accepted delivery, relevant history, content and provenance under the effective C3 applicability overlay. Preserve the original evidence and finding-disposition limits; tree equality alone is insufficient. Inherited baseline history and delivery commits are not thereby scanned commits. No redundant provider scan is required solely to propagate that accepted baseline to a Domain. Changed or uncovered applicable units, revoked acceptance, unresolved findings or superseding adverse evidence stop admission.

Engineering security acceptance and native provider availability are separate facts. Continue to inventory all eight Domain contexts; the seven App 15368 contexts must retain their exact-candidate accepted, coherent completed/success qualification and all applicable engineering obligations. When authenticated complete reads establish that GitGuardian Security Checks / App 46505 has no check result or competing status at exact Main C, record the actual absence (including QUEUED_NO_CHECK_RUN), native satisfaction as NOT_ESTABLISHED, and accepted security reuse separately. Historical PR-head NEUTRAL/scan-skipped is not an actual-C check or a completed scan. Unknown reads and actual pending, failed, cancelled or adverse applicable checks are not covered by the missing-context exception.

Under the operationally effective overlay, MR-2 independently evaluates security-evidence reuse and technical eligibility for the narrow missing-context exception. With every applicable technical condition satisfied, the exact entry may be ELIGIBLE while exception authorization remains NOT_GRANTED. Missing MR-3 approval alone does not block that technical finding. ELIGIBLE grants neither an actual exception nor execution permission. Without an effective overlay or sufficient technical evidence, retain the applicable technical STOP, including STOP_REQUIRED_CHECK.

Only after MR-2 technical eligibility is established, a later distinct single-use Maintainer approval may authorize a named existing human Maintainer to use the existing Domain Ruleset bypass only for the mechanical PR constraint and, if necessary, that expressly recorded missing GitGuardian native context. Bind one full destination ref, B/C/tree, executor, approving Maintainer, Ruleset IDs/digests, contract/amendment/policy and accepted delivery identities, evidence, attempt, expiry and readback. The native-context exception is explicit; native satisfaction must not be fabricated. Possession of an administrative token is not approval. Platform bypass is ruleset-wide, while this authorization is narrower: every other applicable check, engineering, strict/up-to-date, protection, review/thread-resolution, ancestry, activity and authorization condition must independently pass. No other check exception, forced update, deletion, new permission or Ruleset change is granted. Missing separate exact approval blocks MR-3 execution without invalidating an otherwise valid MR-2 technical eligibility finding; all submission-time revalidation remains mandatory.

Manual Preview promotion is limited to an eligible exact dev/current-mainline SHA -> deploy/preview, with accepted integration, destination ancestry, no directly applicable unsatisfied obligations, complete native required checks and applicable engineering validation, active protection and separate authorization. Missing native required evidence is STOP_REQUIRED_CHECK; historical PR-head composite acceptance does not create a check at the selected Dev SHA. No Preview protection bypass is granted. An actor route that bypasses Preview protections is not admitted; use an already authorized protection-respecting path or stop for a separately bounded decision. Preview remains a non-development, non-canonical channel.

Both operations require the C2 server-enforced exact-before-OID condition together with non-force semantics: one GitHub GraphQL updateRefs entry through local gh over HTTPS, binding the existing destination beforeOid=B, accepted afterOid=C and force=false. No creation, deletion, force-with-lease substitution or unconditional update after preflight is admitted. C1 freshness, human reservation and conflict checks, immediate revalidation, and C5 independent remote readback and factual failure/partial/unknown accounting remain mandatory. Identical source/destination is NO_OP with zero write requests. No automatic retry, rollback, compensation or successor dispatch is authorized. No deferred Controller, A1 or D1 is a prerequisite for this manual route.

Current Preview obligation assessment must use the exact #64 convergence chain
[6059877592](https://github.com/k-undurkhaan-2/IELTS-Project/issues/64#issuecomment-6059877592),
[6168084148](https://github.com/k-undurkhaan-2/IELTS-Project/issues/64#issuecomment-6168084148),
[6168806858](https://github.com/k-undurkhaan-2/IELTS-Project/issues/64#issuecomment-6168806858),
the #79 technical acceptance/delivery chain
[7346732262](https://github.com/k-undurkhaan-2/IELTS-Project/issues/79#issuecomment-7346732262),
[7349984074](https://github.com/k-undurkhaan-2/IELTS-Project/issues/79#issuecomment-7349984074),
[7350851154](https://github.com/k-undurkhaan-2/IELTS-Project/issues/79#issuecomment-7350851154),
[7351813195](https://github.com/k-undurkhaan-2/IELTS-Project/issues/79#issuecomment-7351813195),
and the [BG-06 fourteen-row register](https://github.com/k-undurkhaan-2/IELTS-Project/issues/85#issuecomment-7377641808)
with its [v1.2 corrective overlay](https://github.com/k-undurkhaan-2/IELTS-Project/issues/85#issuecomment-7378763181).
Preserve their narrow accepted scopes, historical failures and downstream
obligations. Issue closure alone does not qualify a new candidate or waive any
gate. Apply the [Umbrella-v1.2 dependency-admission fields](https://github.com/k-undurkhaan-2/IELTS-Project/issues/81#issuecomment-7378547104)
to each asserted prerequisite; real-resource and recovery obligations attach to
their applicable build/runtime consumers, not generically to a pure ref update.

Ref promotion, image/artifact preparation, real-resource provisioning and runtime deployment have separate authority and acceptance boundaries. Existing persistent Preview workspace restrictions remain effective. The automation/cleanup follow-up sequence remains deferred under its original dependencies; it does not block independently registered manual feasibility or branch operations once their own gates are met. Resumption of automation requires separate reassessment and explicit authorization.

Implementation requires a separately authorized exact Documentation scope, review/validation and accepted publication through docs/master and the normal Dev/Main integration/promotion path. Record the actual accepted source/commit, policy identity, delivery and operation applicability before manual ref execution; older Main/Dev document bytes must not be represented as this later accepted Documentation policy. Current domain divergence, missing Preview GitGuardian evidence, deployment-feasibility completion and deferred automation are not prerequisites to implementing this policy; all directly applicable later-operation gates remain effective. This section does not amend CI_POLICY.md, runbooks, Rulesets, the original registry or the accepted BG-07 automation Contract.

## Local persistent workspace policy

The accepted logical topology is:

| Workspace | Role |
| --- | --- |
| `control` | `GOVERNANCE_ORCHESTRATION` |
| `main` | `CANONICAL_BASELINE_WORKSPACE` |
| `dev` | `PERSISTENT_INTEGRATION_WORKSPACE` |
| `docs` | `PERSISTENT_DOMAIN_WORKSPACE` |
| `ui` | `PERSISTENT_DOMAIN_WORKSPACE` |
| `ci` | `PERSISTENT_DOMAIN_WORKSPACE` |
| `security` | `PERSISTENT_DOMAIN_WORKSPACE` |
| `preview` | `PERSISTENT_DEPLOYMENT_WORKSPACE` |

The eight-role local topology has been normalized and accepted. Historical
and noncanonical workspaces remain preserved outside the canonical operational
layer. Local workspace normalization remains separately governed.

Before new domain work, synchronize the persistent domain workspace:

```text
git fetch origin
git switch <persistent-domain>
git merge --ff-only origin/<persistent-domain>
```

Require `HEAD == origin/<persistent-domain>` and a clean working tree before
creating a new task branch or worktree. If synchronization cannot fast-forward,
**STOP** and require explicit workspace reconciliation. Do not automatically
merge divergent history, rebase, run `reset --hard`, or discard commits. A
dirty working tree or local-ahead head also fails the pre-task conditions;
preserve the work for reconciliation even if Git reports nothing to merge.

## Three distinct flows

| Operation | Direction |
| --- | --- |
| Development and canonical source promotion | `task -> subject domain -> dev/current-mainline -> main` |
| Canonical baseline refresh | `main -> subject domain` |
| Experimental deployment promotion | `eligible dev SHA -> deploy/preview` |

These operations must not be conflated. In particular,
`dev -> preview -> main` is not the source-control promotion chain.

## Historical and retained branches

Other existing refs may be temporary, historical, retained, salvage sources,
manual-review holds, or deletion candidates. These are distinct from the
long-lived non-authoritative channel class. Their existence does not
establish present contribution authority.
A prefix alone establishes no active authority; use this document and the
relevant issue or maintainer authority instead of inferring a target from a
historical name.

### Documentation governance audit anchor

The historical ref `docs/documentation-governance` has the frozen identity
`372589135a74c23067334876e2736c9d32eef657`. Its status is:

```text
HISTORICAL_AUDIT_ANCHOR
NOT_AN_ACTIVE_CONTRIBUTION_TARGET
```

The intended archive semantic, `ARCHIVED / RETAINED / READ_ONLY`, means:

- Preserve the historical ref and its frozen identity.
- Reject ordinary new development.
- Do not use it as a routine promotion source.
- Protect it against deletion and force-push.
- Retain it as evidence and audit history.

Actual archive-protection mutation: **NOT YET PERFORMED**. These semantics
describe the intended archive state, not a claim that protection has already
been applied. The later archive transaction remains separately governed.

## CI relationship

Push CI currently covers the six existing persistent authority branches. PR
validation and exact CI trust semantics remain governed by the
[CI Policy](CI_POLICY.md). Trigger eligibility does not establish contribution
authority for historical or other noncanonical branches. See
[Development Status](STATUS.md#persistent-domain-branch-architecture) for the
accepted domain-activation evidence.

Future preview/refresh CI requirements are `CI_DOMAIN_FOLLOWUP`. This amendment
does not change `docs/CI_POLICY.md`, Actions, CI triggers, or rulesets. The
existing CI allowlist is a current implementation fact, not evidence that a
future preview or refresh workflow already exists.

## Release and deployment boundary

Branch role does not grant release or deployment authority. Neither `main`,
`dev/current-mainline`, nor any domain head by itself authorizes production
deployment, release publication, or Hosted Service operation. Those actions
require separate authority and acceptance. The experimental preview
channel grants no production authority. Its remote activation was separately
governed and is complete; every deployment still requires separately governed
work.

## Separately governed follow-up sequence

The historical follow-up sequence below retains its separately governed
authority boundaries. Steps 1–2 are complete and accepted. Step 3's later
technical dispositions are governed by the exact #64/#79 evidence and BG-06
register cited above. Automation and dependent cleanup remain indefinitely
deferred under effective Umbrella-v1.3 and IG-S2, with original BG dependencies
unchanged. This historical sequence does not add prerequisites to the
independently registered manual workstreams:

1. `REMOTE_PERSISTENT_TOPOLOGY_COMPLETION`: **COMPLETE / ACCEPTED**.
   `deploy/preview` was created and protected, and its non-authority role was
   validated.
2. `LOCAL_PERSISTENT_WORKSPACE_NORMALIZATION`: **COMPLETE / ACCEPTED**.
   The control, main, dev, docs, UI, CI, Security, and preview workspace topology
   was normalized and accepted.
3. `ISSUE_64_SEQUENTIAL_DEV_CONVERGENCE_REPLAN`: replan convergence under the
   partial-integration and blocking-obligation model.
4. `AUTOMATION_IMPLEMENTATION`: implement conditional main-to-domain refresh
   and eligible-dev-to-preview promotion/deployment under the relevant CI and
   deployment authority.
5. `HISTORICAL_ARCHIVE_AND_LEGACY_CLEANUP`: act only when existing salvage and
   archive prerequisites permit.

No later phase starts automatically through this policy amendment.
