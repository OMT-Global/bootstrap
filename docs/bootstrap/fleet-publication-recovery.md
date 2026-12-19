# Fleet publication recovery

Issue [#62](https://github.com/OMT-Global/bootstrap/issues/62) uses one recovery claim per numeric repository ID. An unresolved claim persists across a renamed repository, changed candidate, new branch, new export nonce or restart. A new operation cannot replace it. Older or incomplete records at the same path also block a claim.

The trusted controller calls `claimPublicationAttempt` with its owned `RuntimePolicy` and `NativePrepublicationOperation`. The operation reader refreshes governance before initialization. The claim requires matching controller revisions and projection digests, and reads the recovery directory only from the installed policy. Keep this directory outside the candidate, generator and runtime scratch checkouts. The record binds the operation ID and context digest, reviewed source and destination objects and branch, target policy, and enrolled exporter workflow and actor. It preserves the reviewed branch spelling.

Before enabling writes, the publisher must meet the [branch naming rule in ADR-0062 §7](../decisions/ADR-0062-governed-public-fleet-runtime.md#7-failure-and-retry-state). The current operation derives its ID from a context that already contains the reviewed branch. A conforming publisher must determine the branch ID without feeding the resulting branch name back into that ID, then validate and independently review the final branch and signed commit together. Renaming an already reviewed branch would invalidate that binding.

The directory must be canonical, private to the current OS user, and owner-writable. The module checks directory and file identities and modes, creates the claim directory exclusively, and appends bounded, hash-linked records with exclusive `0600` files. It flushes each file and the containing directory, then rereads the exact record before returning. These checks assume trusted ownership of the host and recovery path and do not provide a storage guarantee against a privileged host administrator or filesystem failure.

Keep this recovery directory stable across controller policy revisions. A planned directory migration requires reconciliation of unresolved records before any new controller uses the replacement directory.

The default `bootstrap upgrade-public-repository --request <file>` dry run reports `publication-attempt-blocked` when the selected repository has an unresolved claim or the configured directory cannot be verified. It still returns the plan. Check that the directory is available and private to the operator, then reconcile any existing claim before attempting publication.

## Native evidence and target writes

An initialized claim starts at `ready`. The controller must await a durable intent before initiating each effect. It records confirmation only after independently verifying the provider response. The journal requires the following order.

1. **Queue the signed public envelope privately.** Record the native evidence run ID, the controller's verified GitHub run and attempt and workflow revision, and the exact signing intent digest before contacting the signer. Confirm the same intent, signed envelope digest, and exact ancillary queue object version.
2. **Capture privately.** Record the exact admitted operation digest and link it to the queued public envelope. On verified storage, record the matching admission and envelope digests, the exact payload object version, and the signed receipt and control-record digests.
3. **Export the public artifact.** Record the exact native export authorization ID and digest, dispatch-input digest, correlation nonce, and the bound queue version and capture digests before dispatch. Require the same authorization digest when confirming the uniquely correlated first exporter attempt, enrolled workflow revision and actor, artifact ID, archive and envelope digests, and exact entry `provenance/runs/<candidate-sha>/<evidence-run-id>/public-envelope.json`. The exporter run ID is separate from the evidence run ID.
4. **Create the target branch and PR.** After verifying native evidence and acquiring the separately scoped target App session, record the branch-write intent, the exact branch and commit observation, the PR-write intent, and the verified PR number and URL. Before recording each target write intent, the journal refreshes governance using the original reviewed operation and matches its operation ID and context digest against the claim. A changed or unavailable observation leaves the last attempted effect and the repository barrier in place. The publisher must also check current eligibility immediately before each remote mutation.

The private journal stores only the bounded identifiers and digests needed for reconciliation. It never stores raw provider response bodies, signed envelopes, submitted summaries, storage addresses, credentials or transport logs. Public recovery facts omit native record contents, versions and control hashes. An export caller must construct its public dispatch inputs from the approved public contract without serializing a private journal record.

The controller independently authenticates provider responses and verifies capture receipts, archive contents and GitHub PRs. The journal records those observations and conveys no authority to make a network request. The eventual controller must obtain the corresponding owned proofs and check them immediately before each provider effect.

## Uncertain results

An error during a record write, flush, cancellation check or verification is terminal for that in-process attempt. Recovery preserves the barrier even when no provider response was observed or a partially written record remains. `recordPublicationReconciliation` can retain a bounded reason and known public PR facts, and `closePublicationAttempt` only closes local descriptors. The read-only `publicationRepositoryBlocked` observation does not reserve a repository.

Every outcome in this component retains the barrier, including a recorded `published` result. Archiving and releasing it after a verified publication requires a genuine completion and credential/resource cleanup receipt from the eventual publisher.

### PR observations: known facts are not completion

`recordPublicationPullRequestReadback` consumes `pr-write-attempted` once. It checks creation and readback synchronously against the owned repository identity, reviewed head/base commits and branches, including the default branch captured privately from the verified operation at claim. It does not derive expectations from either response or guess a missing base branch.

- **Matching valid pair:** records `published` bookkeeping with only the number and canonical URL. Both records must agree on PR ID and number as well as the expected repository and refs. Structural agreement proves neither fresh, independent transport nor publication authority; the barrier remains retained and authority remains `none`.
- **Missing, malformed or conflicting readback:** records `reconcile-required` with `verification-failed`, retaining only independently validated creation number/URL, not facts adopted from readback.
- **Missing/invalid creation or unavailable binding:** records reconciliation without PR facts, even if readback looks valid. Older claims can lack the private base binding; a plausible URL is not a substitute.
- **Already cancelled:** records reconciliation with `cancelled`, retaining validated creation facts only when available, even if the pair otherwise matches.

The legacy `recordPublicationPullRequestObserved` records a number/canonical-URL claim; it does not perform the paired checks. `recordPublicationPullRequestReconciliation` separately validates creation against the owned binding for a supplied reconciliation reason. Generic `recordPublicationReconciliation` retains facts already held; it does not validate new PR responses. None performs a remote read or proves completion.

### Cancellation and recording faults

Cancellation or faults during audit, write, flush or subsequent checks can reject the paired call while preserving validated creation facts for `closePublicationAttempt`. Those facts may not have reached a complete durable record. Conversely, a `published` record may already be durable when cancellation or a later fault causes rejection and `reconcile-required` close facts. Preserve both observations; do not rewrite the journal to make them agree or replay the call. A known URL is not completion, retry permission or proof of a fresh independent read.

### Stop and reconcile

1. Stop further writes on uncertainty. Do not retry a push or PR creation, blindly adopt an existing object (including a same-commit branch), delete remote objects, or remove/replace recovery records to clear the barrier. A missing URL does not establish that no remote write occurred.
2. Before human reconciliation, preserve existing journal evidence and available operation/response observations privately, including the owned intent, last attempted action, returned/close facts and any known public URL. Keep credentials and raw private logs out of public reports and PRs; do not add raw responses to the bounded journal.
3. Using separately authorized reads, inspect the actual remote repository and PR against the owned intent: numeric repository identity, public/non-fork identity and default branch; canonical PR URL, ID/number and open/merged/closed state; exact head/base repository, ref names and commits. Check the actual branch tip against the reviewed candidate and base binding. Record drift or unavailable evidence for the human rather than guessing, adopting or repairing it. See the [Git transport runbook](fleet-publication-git.md) for new-ref/readback and cleanup boundaries.
4. Bring discrepancies, cancellation and credential/resource-cleanup uncertainty to human reconciliation. Restart or a changed candidate/branch does not clear the repository-wide barrier. Closing local descriptors or seeing `published` does not release it; the eventual verified completion/cleanup path remains separate integration work.

Source tests use real disposable local Git objects, ephemeral SSH signatures and the real local journal, with synthetic policy/operation/provider observations and explicit test sequencing. They do not constitute a production publisher, live-provider verification or production enforcement of that sequencing. Real provider operations and the separate PR-bound capture remain outside this recovery component.
