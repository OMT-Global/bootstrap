# Dogfood GitHub capability evidence

Governing issue: [#63](https://github.com/OMT-Global/bootstrap/issues/63).

## Verification on 2026-12-18

Coordinator verification at [Flow `2472f87`](https://github.com/OMT-Global/flow/tree/2472f87f62fe2c1960680d0ee59476afd06eda9e) and [Bootstrap `3a70495`](https://github.com/OMT-Global/bootstrap/tree/3a704959ae2ea079f65ab55139e3722e6ae7946b) found repo-only plans with five and 50 unchanged managed outputs respectively, including ownership records. Conformance reported 18 passes for Flow and 17 for Bootstrap, with one license-recognition warning each and zero blockers. Declared labels matched (65 Flow, 30 Bootstrap), as did configured environments (three Flow, four Bootstrap). These observations apply to those revisions and that date only.

One API caveat remains: provisioning requests `allow_fork_syncing: true`, while the API reported `false` for both unlocked non-forks. GitHub describes this flag for locked branches in [Update branch protection](https://docs.github.com/en/rest/branches/branch-protection#update-branch-protection). This difference is neither evidence of failed active enforcement nor evidence of exact byte parity between requested and observed settings.

This bounded verification is not a blanket compliance or release claim. Bootstrap’s [immutable release pilot #27](https://github.com/OMT-Global/bootstrap/issues/27) and the full [dogfood migration #63](https://github.com/OMT-Global/bootstrap/issues/63) remain open.

## Verification on 2026-12-01

The read-only repository plans found all 50 managed Bootstrap files and all five managed Flow files unchanged. Local conformance reported 17 passes for Bootstrap and 18 for Flow, with zero blockers in either repository. The corrected planner verified CodeQL coverage at both checked commits. [Bootstrap source](https://github.com/OMT-Global/bootstrap/tree/ec091b1c87b3db231fc461240080258c6075d6ea) · [Bootstrap CodeQL run](https://github.com/OMT-Global/bootstrap/actions/runs/46663121866) · [Flow source](https://github.com/OMT-Global/flow/tree/a7d82922dceee4bd356237a21b189f94ce9edfb4) · [Flow CodeQL run](https://github.com/OMT-Global/flow/actions/runs/46185958555)

Each local report retained one warning about license recognition. GitHub identified both licenses as MIT and returned the same license file at both commits. [Bootstrap license](https://api.github.com/repos/OMT-Global/bootstrap/license?ref=ec091b1c87b3db231fc461240080258c6075d6ea) · [Flow license](https://api.github.com/repos/OMT-Global/flow/license?ref=a7d82922dceee4bd356237a21b189f94ce9edfb4)

GitHub’s signed release attestation verified Flow’s immutable `v1.0.1` tag object and the digests of all four downloaded assets. Both repositories’ policy snapshots matched the file in that release. Bootstrap still had no published GitHub Release. Its first immutable release remains open under the pilot. [Flow release](https://github.com/OMT-Global/flow/releases/tag/v1.0.1) · [Flow release record](https://github.com/OMT-Global/flow/issues/23#issuecomment-4966784516) · [Bootstrap releases](https://github.com/OMT-Global/bootstrap/releases) · [Bootstrap pilot](https://github.com/OMT-Global/bootstrap/issues/27)

## Verified dogfood outcomes on 2026-11-17

The comparison used published Bootstrap `4062ce0` and Flow `a7d8292` with read-only GitHub observations. Both manifests resolved their pinned Flow policy bundle at the immutable Flow `v1.0.1` release. Conformance passed the action and reusable-workflow pin checks on those trees. [Bootstrap source](https://github.com/OMT-Global/bootstrap/tree/4062ce00d678555fd6c711c0df9f0d28ec6627ab), [Flow source](https://github.com/OMT-Global/flow/tree/a7d82922dceee4bd356237a21b189f94ce9edfb4), [immutable Flow release](https://github.com/OMT-Global/flow/releases/tag/v1.0.1)

| Check | Bootstrap | Flow |
| --- | --- | --- |
| Conformance | 17 passed, one warning, zero blockers | 18 passed, one warning, zero blockers |
| Managed outputs in the repository plan | 50 unchanged | 5 unchanged |
| Manifest-declared label names, colors, and descriptions | 30 matched | 65 matched |
| Compared repository, branch, and environment settings | 36 matched | 31 matched |
| Dependency graph packages and dependency review activation | 121 packages, enabled | 7 packages, enabled |

The settings comparison covered repository features and merge methods, the required status check and approval settings, linear history, and environment reviewer and branch rules. The initial comparison found Bootstrap's missing `release-publish` environment. After authorized configuration, GitHub confirmed the two eligible reviewers, prevention of self-review, the protected-branch restriction, and disabled administrator bypass. The approved stage and production protections also matched both manifests. [Bootstrap branch protection](https://api.github.com/repos/OMT-Global/bootstrap/branches/main/protection), [Flow branch protection](https://api.github.com/repos/OMT-Global/flow/branches/main/protection), [Bootstrap environments](https://api.github.com/repos/OMT-Global/bootstrap/environments), [Flow environments](https://api.github.com/repos/OMT-Global/flow/environments)

All seven observed public security controls passed conformance in both repositories. Hosted CodeQL succeeded for the configured languages at the inspected commits, and the dependency-review action succeeded in a recorded pull-request run in each repository. The one warning in each conformance report concerned GitHub license recognition. The license API identified MIT and returned the same LICENSE blob for both repositories. [Bootstrap CodeQL and SBOM](https://github.com/OMT-Global/bootstrap/actions/runs/44180346884), [Flow CodeQL](https://github.com/OMT-Global/flow/actions/runs/43779104432), [Bootstrap dependency review](https://github.com/OMT-Global/bootstrap/actions/runs/43779318324), [Flow dependency review](https://github.com/OMT-Global/flow/actions/runs/43160345303), [Bootstrap license](https://api.github.com/repos/OMT-Global/bootstrap/license), [Flow license](https://api.github.com/repos/OMT-Global/flow/license)

Bootstrap extended validation and attestation verification passed at the inspected commit. Flow workflow lint, extended validation, and its CI Gate passed at the inspected commit. Bootstrap's first immutable release and evidence from the exact published package remain open under the release pilot. [Bootstrap validation](https://github.com/OMT-Global/bootstrap/actions/runs/44180346983), [Bootstrap attestation](https://github.com/OMT-Global/bootstrap/actions/runs/44180346959), [Flow CI](https://github.com/OMT-Global/flow/actions/runs/43779104390), [release pilot #27](https://github.com/OMT-Global/bootstrap/issues/27)

## 2026-11-08 baseline

Captured 2026-11-08 at 15:24–15:27 UTC (09:24–09:27 America/Chicago) through authenticated, read-only GitHub REST and GraphQL requests. Both repositories are public and use `main`. This is a point-in-time observation, not approval to change settings or a claim that the dogfood migration is complete. No alert contents, credentials, or secret values were requested.

## Seven public security controls

| Control | Bootstrap | Flow | Evidence and next action |
|---|---|---|---|
| Code scanning | Supported and operating | Supported and operating | Successful default-branch CodeQL analyses exist for the configured languages; see exact analyses below. This is semantic execution evidence, rather than an inference from an empty HTTP 200 response. |
| Dependabot alerts | Enabled | Enabled | `GET /repos/OMT-Global/{repo}/vulnerability-alerts` returned HTTP 204 for each repository, the enabled-state response. |
| Dependabot security updates | Misconfigured: disabled | Enabled | `GET /repos/OMT-Global/{repo}/automated-security-fixes` returned HTTP 200 with `enabled:false, paused:false` for Bootstrap and `enabled:true, paused:false` for Flow. Bootstrap requires an authorized settings repair and reinspection. |
| Dependency graph | Unverified | Unverified | Each SBOM request returned HTTP 404 `Not Found`; GraphQL returned zero dependency manifests. Neither response establishes supported-and-enabled graph operation or a plan limitation. Verify graph enablement and a populated manifest/SBOM before recording support. Dependency-review activation also remains unverified, as described below. |
| Private vulnerability reporting | Enabled | Enabled | `GET /repos/OMT-Global/{repo}/private-vulnerability-reporting` returned HTTP 200 with `enabled:true` for both. |
| Secret scanning | Misconfigured: disabled | Enabled | The repository metadata's `security_and_analysis.secret_scanning.status` was `disabled` for Bootstrap and `enabled` for Flow. No plan-limit error was observed; do not classify the disabled Bootstrap configuration as unsupported. |
| Push protection | Misconfigured: disabled | Enabled | The repository metadata's `security_and_analysis.secret_scanning_push_protection.status` was `disabled` for Bootstrap and `enabled` for Flow. Bootstrap requires an authorized settings repair and reinspection. |

The repository metadata also reports auto-merge and delete-branch-on-merge enabled for both repositories. GitHub recognizes the published `LICENSE` as MIT in both; that recognition does not authorize Bootstrap to adopt or replace an unmanaged license.

### Code scanning: exact execution evidence

- Bootstrap: [analysis 2114941709](https://api.github.com/repos/OMT-Global/bootstrap/code-scanning/analyses/2114941709), created 2026-11-06 at 19:59:58 UTC; `refs/heads/main`, commit `7bb026dce82996a30ea38428fa9919613e9977c7`, category `/language:javascript-typescript`, `.github/workflows/security.yml:codeql`, empty `error` and `warning`. This matches the manifest's configured JavaScript/TypeScript language.
- Flow: [analysis 2119251979](https://api.github.com/repos/OMT-Global/flow/code-scanning/analyses/2119251979), created 2026-11-07 at 20:22:00 UTC; `refs/heads/main`, commit `669d095891a2fa2c9772735edf3e9cdf44c1214f`, category `/language:python`, dynamic default setup, empty `error` and `warning`. This matches the manifest's configured Python language. [Analysis 2119251904](https://api.github.com/repos/OMT-Global/flow/code-scanning/analyses/2119251904) also covers `/language:actions` at the same commit.

These successful analyses establish that code scanning is currently usable on these repositories. Historical failed runs or older plan-limit reports must not override this current evidence. They do not establish results for a future PR head.

### Dependency graph and dependency-review activation

The [Bootstrap SBOM endpoint](https://api.github.com/repos/OMT-Global/bootstrap/dependency-graph/sbom) and [Flow SBOM endpoint](https://api.github.com/repos/OMT-Global/flow/dependency-graph/sbom) each returned HTTP 404 `Not Found`. The following read-only GraphQL fields returned `totalCount:0, nodes:[]` for each repository:

```graphql
repository(owner: "OMT-Global", name: "bootstrap") {
  dependencyGraphManifests(first: 10) {
    totalCount
    nodes { filename parseable exceedsMaxSize }
  }
}
```

The same query was made with `name:"flow"`. Empty manifest connections do not prove graph enablement; an unavailable SBOM does not by itself prove a GitHub plan limitation.

The [Bootstrap repository variable](https://api.github.com/repos/OMT-Global/bootstrap/actions/variables/DEPENDENCY_REVIEW_ENABLED) and [Flow repository variable](https://api.github.com/repos/OMT-Global/flow/actions/variables/DEPENDENCY_REVIEW_ENABLED) each returned HTTP 404 `Not Found`. The named [organization variable](https://api.github.com/orgs/OMT-Global/actions/variables/DEPENDENCY_REVIEW_ENABLED) could not be inspected: HTTP 403, requiring organization-admin or Actions-variables permission. Therefore repository-level activation is absent, while an inherited organization value remains unverified. No `dependencyReviewEnabled:true` observation is warranted.

The [capability snapshot contract](conformance.md) has no `unverified` observation enum. Omit the dependency-graph observation from a machine snapshot until graph and activation evidence are established; conformance will report that missing observation as an explicit warning. Do not substitute `unsupported` or `supported` to make the report green.

## Live governance compared with the resolved manifests

| Surface | Bootstrap | Flow |
|---|---|---|
| Required PR checks | Strict/up-to-date `CI Gate`; matches manifest | Strict/up-to-date `CI Gate`; matches manifest |
| Approvals | One, stale-review dismissal, code-owner review, approval after the latest push; matches manifest | Same controls; matches normalized manifest defaults |
| History/admin enforcement | Linear history and administrator enforcement enabled | Same |
| Code owners | Live `* @jmcte @athena-omt`; manifest declares only `@jmcte`. Preserve the additional live reviewer until the manifest catches up under review. | Live `* @OMT-Global/omt-codeowners`; manifest supplies no code-owner entries. Record and reconcile this ownership difference before applying generated ownership files. |
| `dev` environment | No required reviewers; matches open development policy | No required reviewers; matches normalized open development policy |
| `stage` environment | Required reviewer `jmcte`, self-review prevented; matches manifest | No reviewer rule. Normalized policy requests approval and self-review prevention but has no reviewer targets; resolve reviewer ownership before applying. |
| `prod` environment | Required reviewer `jmcte`, self-review prevented, protected-branch deployment policy; matches the current generator's projection of `[main]` | Protected-branch deployment policy but no reviewer rule; normalized policy requests approval/self-review prevention with no reviewer targets. Resolve reviewer ownership first. |

Both branch-protection responses reported signature enforcement disabled. Their current manifests do not request signature enforcement, so this observation is not an added governance requirement. The environment implementation maps a sole default-branch selector to GitHub's protected-branch policy; it does not create a literal `main`-only custom policy.

Sources (all returned HTTP 200 unless a different status is stated above): [Bootstrap repository](https://api.github.com/repos/OMT-Global/bootstrap), [Flow repository](https://api.github.com/repos/OMT-Global/flow), [Bootstrap branch protection](https://api.github.com/repos/OMT-Global/bootstrap/branches/main/protection), [Flow branch protection](https://api.github.com/repos/OMT-Global/flow/branches/main/protection), [Bootstrap CODEOWNERS](https://github.com/OMT-Global/bootstrap/blob/7bb026dce82996a30ea38428fa9919613e9977c7/CODEOWNERS), [Flow CODEOWNERS](https://github.com/OMT-Global/flow/blob/669d095891a2fa2c9772735edf3e9cdf44c1214f/CODEOWNERS), [Bootstrap environments](https://api.github.com/repos/OMT-Global/bootstrap/environments), [Flow environments](https://api.github.com/repos/OMT-Global/flow/environments), [Bootstrap manifest](https://github.com/OMT-Global/bootstrap/blob/7bb026dce82996a30ea38428fa9919613e9977c7/project.bootstrap.yaml), and [Flow manifest](https://github.com/OMT-Global/flow/blob/669d095891a2fa2c9772735edf3e9cdf44c1214f/project.bootstrap.yaml).

## Remaining evidence

Reinspect after any approved repair. Capture populated dependency-graph evidence and the effective activation variable with sufficient permission. Reconcile code-owner and environment-reviewer declarations before remote application. Then run conformance using the freshly captured snapshot and the actual migrated source revision. These read-only observations do not close #63, attest a new PR, or replace the required Flow-first migration and live CI evidence.
