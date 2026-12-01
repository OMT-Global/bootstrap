# Native capture producer intake

The capture worker accepts a signed admission and public envelope from the enrolled controller. It authenticates the controller connection, checks the original job, and acknowledges the exact bytes on that connection. The acknowledgement lets the same capture worker start one producer intake on a separate connection. The worker rechecks the controller and capture jobs before handing off the intake.

The producer signs its submission and proves ownership of its separate transport key on the challenged connection. Its submission binds the admitted repository, commit, run, configuration and exact evidence bytes. Every validation summary must name the admitted commit. Every review summary must name the reviewer assigned to that producer in the signed enrollment. Each reviewer ID belongs to one producer.

The controller sends its signed admission on the pinned HTTPS endpoint. After acknowledgement, the producer reserves the admission and submission identifiers on the original producer connection. The worker checks the submitted category policy against the digest pinned in both the deployment and admission. The grant for that repository and producer restricts issues, reviewers and validation checks.

The capture worker consumes the reservation once, refreshes the controller, capture worker and configuration, and seals its original private evidence buffer with a scoped KMS data key. It sends the resulting ciphertext to the existing immutable writer with a generated capture ID and exactly 90 days of Governance retention from admission. Cancellation, socket closure or a lost storage acknowledgement ends that attempt. A failed or uncertain result requires reconciliation.

A successful upload returns the version, capture time, ciphertext digest and length to the local capture worker. The independently enrolled verifier checks the actual object version, complete ciphertext and retention before receipt issuance. Local tests pass genuine upload facts between the two fabricated role contexts. Production still needs an authenticated handoff between those isolated workers.
