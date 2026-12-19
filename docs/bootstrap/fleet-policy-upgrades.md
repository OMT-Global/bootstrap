# Fleet Policy Upgrades

Use `bootstrap upgrade-plan --input inventory.json --json` to produce a non-mutating inventory before preparing upgrade PRs. Omit `--json` for human-readable output.

For inventory derived from public repository observations, use
[`bootstrap inventory-public-fleet`](fleet-public-inventory.md). It collects policy
bindings, managed drift and declared exceptions while retaining pending pilot gates.

Each manually prepared inventory entry records repository, class, current and target exact SemVer policy versions, optional exception, and pilot outcome. Patch upgrades become eligible only after a passing first representative per class for the same target version. An invalid pilot cannot confer a pass; pending or missing pilot outcomes block later class members, and failed pilots and their class batch are blocked until remediation. The plan blocks every class containing a duplicate repository string, comparing without case or surrounding whitespace; this does not detect remote aliases. If the inventory mixes target versions within a class, run a separate plan with a representative pilot for each target; an optional leading `v` does not distinguish otherwise identical versions. Minor upgrades require independent review; major upgrades require notification and an accepted ADR. Exception-bearing upgrades require human review.

Only the selected representative’s outcome controls the class gate. If another row records `failed`, the manual planner warns in both text and JSON, even when the row is `eligible`. Check whether the representative changed, reconcile the earlier failure and document remediation before rollout. Eligibility alone is not approval.

The first representative is selected by locale-independent UTF-16 code-unit ordering of class and repository names. Identical class and repository strings retain input order; this does not authenticate or normalize repository identities.

The input must be a JSON array of objects with nonblank string `repo` and `repoClass`, and string `currentPolicy` and `targetPolicy` fields. If present, `exceptionId` must be a nonblank string and `pilotOutcome` must be `pending`, `passed`, or `failed`. A missing pilot outcome remains pending. The command rejects malformed inventory before producing a plan; invalid version strings are still represented as blocked entries.

Policy versions use numeric `X.Y.Z` triplets, optionally prefixed by `v`. Components cannot contain leading zeros, and the target must be strictly newer. Components are compared exactly even beyond JavaScript's safe-integer range. Prerelease/build labels, ranges, and surrounding whitespace are not accepted.

The planner does not create PRs, execute target-repository code, or verify remote pilot outcomes. Operators must attach policy diff, validation, exceptions, and provenance evidence to any governed upgrade PR.

## Governed upgrade dry run

[#62](https://github.com/OMT-Global/bootstrap/issues/62) remains open for governed PR generation. [#268](https://github.com/OMT-Global/bootstrap/pull/268) prepares exact candidates. [#272](https://github.com/OMT-Global/bootstrap/pull/272) and [#273](https://github.com/OMT-Global/bootstrap/pull/273) provide runtime policy and pilot verification. [#274](https://github.com/OMT-Global/bootstrap/pull/274) and [#275](https://github.com/OMT-Global/bootstrap/pull/275) provide native review and signing.

The governed command plans a single selected repository. Its read-only plan needs a clean trusted Linux Bootstrap generator checkout at the current public controller commit, the controller's enrolled `fleetRuntime` policy, and current public governance evidence. The request selects one public repository by name and numeric ID, an exact Flow target and digest, and the existing local paths. Keep request files local. The paths below are fabricated.

```sh
bootstrap upgrade-public-repository --request ./upgrade-request.json
bootstrap upgrade-public-repository --request ./upgrade-request.json --json
```

On an enrolled Linux installation, the owner can use the packaged
`bootstrap-fleet-read` command in the protected service context. It accepts the
same base `upgrade-public-repository` and `observe-fleet-pilot-ci` arguments shown
here (`--request`, `--json`, and the pilot `--merged-commit`), but NOT the ordinary
`bootstrap` dry-run's `--policy-evidence` flag: the protected reader rejects that
flag as invalid usage (status 2) before any installation access.
The installation verifies a pinned controller image and a signed, time-limited
read enrollment. A separate broker holds the read App signer. The controller
receives a local connection for this invocation. The service releases the report
after both processes confirm cleanup.

The source ships with its installation profile unset. In that state
`bootstrap-fleet-read` exits with status 2. Ordinary `bootstrap` commands
continue to use anonymous reads.

```json
{
  "repository": "example/widget",
  "repositoryId": 501,
  "originalRoot": "/home/example/checkouts/widget",
  "generatorRoot": "/home/example/checkouts/bootstrap",
  "generatorCommit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "target": {
    "ref": "refs/tags/v1.2.3",
    "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
  },
  "cohortComment": 720
}
```

A verified plan exits zero and reports the selected base, rollout role, pilot status, and pending publication gates. Missing, blocked, or stale evidence exits nonzero with a redacted reason. Publication remains unavailable in this source stage, and `--publish` exits nonzero. A passing pilot requires the merged PR and CI evidence below.

### Pilot outcomes and remediation

The enrolled human pilot actor records outcomes in the configured governance issue. Each comment body consists of the marker line and a single compact JSON line in `JSON.stringify` form. Paste just those two lines as the comment body, ending immediately after the JSON object. Select the current cohort and its exact target digest. The examples below are fabricated alternatives.

A passing record binds an actual merged PR, its exact candidate and merge commits, and successful CI evidence for the recorded target.

After verifying the pilot's merged PR, keep the exact repository and target in
its upgrade request. If Bootstrap advanced, update the generator checkout and
commit in that request to the current public controller. Supply the full
lowercase pilot merge commit SHA to obtain the four CI fields.

~~~sh
bootstrap observe-fleet-pilot-ci --request ./upgrade-request.json \
  --merged-commit "$PILOT_MERGE_COMMIT" --json
~~~

Copy the returned `ci` object into the passing outcome. The command checks that
the merge commit is still the pilot's current default head, the installed
policy matches the exact requested target, and the supported extended
validation completed successfully. The human pilot actor still submits the
outcome. An inconclusive observation exits nonzero. Omit `--json` to read the same
evidence as text.

```text
PRS-FLEET-GOVERNANCE-001
{"schemaVersion":1,"kind":"pilot-outcome","outcome":"passed","cohort":720,"repositoryId":501,"targetDigest":"1111111111111111111111111111111111111111111111111111111111111111","candidateCommit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","mergedCommit":"cccccccccccccccccccccccccccccccccccccccc","pullNumber":42,"ci":{"runId":900,"attempt":1,"evidenceSha256":"2222222222222222222222222222222222222222222222222222222222222222","workflowSha256":"3333333333333333333333333333333333333333333333333333333333333333"}}
```

A failed outcome can refer to a candidate whose PR has yet to merge. Supply a merge commit only when the PR actually merged.

```text
PRS-FLEET-GOVERNANCE-001
{"schemaVersion":1,"kind":"pilot-outcome","outcome":"failed","cohort":720,"repositoryId":501,"targetDigest":"1111111111111111111111111111111111111111111111111111111111111111","candidateCommit":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","pullNumber":42,"failure":"The representative failed validation."}
```

A remediation record references the failed outcome's comment ID. This permits the representative to retry. Later members of the same class stay blocked until an authenticated pass for that target.

```text
PRS-FLEET-GOVERNANCE-001
{"schemaVersion":1,"kind":"remediation","cohort":720,"repositoryId":501,"targetDigest":"1111111111111111111111111111111111111111111111111111111111111111","failedComment":723,"resolution":"The failed validation was corrected and reviewed."}
```

### Publication recovery

The forthcoming executor depends on the exact signed candidate, verified native capture and provenance, and the narrowly scoped App. After an uncertain branch write, PR creation, or credential cleanup, retain the attempt and reconcile the exact ref and PR with a maintainer. The unresolved repository record blocks a fresh attempt for that numeric repository, including a regenerated candidate or different branch.

### Policy evidence comparison (`--policy-evidence`)

The opt-in `--policy-evidence` flag adds a read-only source/target policy evidence view to the
`upgrade-public-repository` dry run (human and `--json`). It shows, separately for source and target,
the exact observed Flow publisher commit, the canonical SHA-256 digest and the RESOLVED policy content
version (never inferred from tag refs), plus a publisher compare link
`https://github.com/OMT-Global/flow/compare/<source>..<target>` built only from verified observations and
immutable 40-hex commit SHAs (a two-dot range, so divergent histories cannot hide a changed file).

Successful opt-in reports also show the selected repository's declared exception count
(`declaredExceptionCount` at JSON top level), including zero when the owned manifest's
`exceptions` array is available. The count is declarations only, not approval, and
reveals no exception IDs or details. It is omitted when the array is unavailable and
from default, blocked, and publication-unavailable reports. No additional reads occur.

Scope and limits: this is an ordinary `bootstrap` dry-run feature ONLY; the packaged protected
`bootstrap-fleet-read` reader does not accept `--policy-evidence` and rejects it as invalid usage
(status 2) before any installation access. It is a REPOSITORY COMPARISON, not proof of tests and not a
policy-only diff. It confers no authority, performs no new reads, mutates nothing and publishes nothing;
`--publish` remains unavailable. The default output (flag absent) is byte-identical to the prior dry
run. Identity, target digest, missing/blank resolved versions and non-40-hex commits fail closed to a
blocked report with no evidence disclosure. Version compatibility remains upstream in
`resolveFlowPolicy`; this view adds no version policy.

```sh
bootstrap upgrade-public-repository --request ./upgrade-request.json --policy-evidence
bootstrap upgrade-public-repository --request ./upgrade-request.json --policy-evidence --json
```

## Reconciliation recovery

The separate `bootstrap reconcile --apply-repo --create-pr` command handles generic file drift, not version-aware upgrade execution. It has no transactional fleet rollback or automatic resume journal. Review each repository result after interruption or failure; successful repositories are not rolled back when another repository fails.

Reconciliation creates a new branch and refuses to reset an existing branch with the same name. A same-day retry may therefore fail with an existing-branch error. Inspect and finish the existing recovery branch and any remote PR before starting another attempt; use a distinct `--branch-prefix` only for an intentionally new run.

If apply, staging, or commit fails with dirty output, reconciliation leaves those files and the index on the recovery branch. A subsequent apply is blocked while that worktree is dirty, even if its generated files already match the templates. Inspect the status, diff, staged diff, and reported branch before manually completing or reverting the attempt. Do not interpret matching files as proof that a commit, push, or PR succeeded.

After a clean commit, reconciliation attempts to restore the starting branch even if push or PR creation failed. Recovery commits remain on the reconciliation branch. If restoration also fails, the report records both errors; if the PR was already created, its URL remains in the failed result. Inspect local and remote state before resuming an interrupted run, since a process killed before report completion cannot record its final outcome.

### Incomplete PR text preview (`--pr-preview`)

Ordinary `bootstrap upgrade-public-repository --request ./upgrade-request.json --pr-preview`
adds an explicitly incomplete DRAFT title and Markdown body. With `--json`, these are
`prPreview.title` and `prPreview.body`. It can be combined with `--policy-evidence`;
without either flag, prior output is unchanged. The protected reader does not gain this option.

The preview reuses owned policy evidence without additional reads. Only validated scalar
versions, digests, commits, risk, role and declaration count enter its fixed prose; an
unavailable declaration array is labeled unavailable, never zero. Counts are not approvals;
exception review remains separate. The fixed publisher two-dot comparison is not proof of
tests or a policy-only diff. Major upgrades still require notification and an accepted ADR.
Candidate commit/diff, executed tests, provenance and independent review remain explicitly
missing. No pilot pass, approval, authority or auto-merge is asserted; no PR is created.
Blocked and `--publish` reports contain no preview. Existing gates and publication limits remain.

Preview display bounds do not restrict valid canonical decimal policy versions: numeric
components may be arbitrarily long, without coercion or relaxed syntax. Titles longer
than 256 characters use a fixed incomplete-draft fallback. Body versions remain exact
through 1024 characters per token; larger valid tokens are explicitly labeled
`[version omitted: exceeds 1024 characters]`, never silently truncated. Digests and
the exact publisher comparison remain present. Invalid tokens are rejected before display.

The incomplete preview mirrors the generated PR template's section order: Summary,
Governing Issue, Validation, Bootstrap Governance, Merge Automation, Notes. It is an
outline, not a filled template or evidence of governing-issue sufficiency, material
classification, decisions, testing, provenance, independent approval or merge readiness.
For successful ordinary previews, the public cohort record autolink is derived only
from the owned runtime governance repository/issue and selected validated cohort comment.
No request URL or prose is used, and no new reads occur. The pure formatter permits an
absent record (explicitly unavailable), but rejects a supplied unsafe slug or nonpositive,
non-safe-integer issue/comment ID. No completion or closure assertion is made.

Successful ordinary dry-run reports project the selected repository's nonempty declared
exceptions as a separate human-review requirement, even when exact exception decisions
already satisfied governance. An otherwise eligible plan row is reported as review-required
without contradictory eligibility prose; existing representative and major/minor review
requirements remain. This is report-only, not an assertion that approval is absent or present.
Owned observations and gates are unchanged. No IDs/details or another repository's declarations
are reported, and declaration counts remain limited to the existing opt-in presentation.
