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

Source tests use temporary local directories and fabricated effect observations. Real provider operations and the separate PR-bound capture remain outside this recovery component.
