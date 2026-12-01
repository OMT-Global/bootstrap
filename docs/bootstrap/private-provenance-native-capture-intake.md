# Native capture producer intake

The capture worker accepts a signed admission and public envelope from the enrolled controller. It authenticates the controller connection, checks the original job, and acknowledges the exact bytes on that connection. The acknowledgement lets the same capture worker start one producer intake on a separate connection. The worker rechecks the controller and capture jobs before handing off the intake.

The producer signs its submission and proves ownership of its separate transport key on the challenged connection. Its submission binds the admitted repository, commit, run, configuration and exact evidence bytes. Every validation summary must name the admitted commit. Every review summary must name the reviewer assigned to that producer in the signed enrollment. Each reviewer ID belongs to one producer.

Only the authenticated delivery path can return replay identifiers from an owned intake, one for the admission and one for the producer request. The capture worker can inspect them while it owns the intake on the original producer connection. Cancellation, connection close, expiry or explicit discard clears the evidence buffer. An in-process diagnostic intake can validate a signed source but cannot hand off replay identifiers.

The pinned HTTPS listener accepts controller delivery. On the original producer connection, the worker can reserve each replay identifier with a conditional write and verify the returned object version. It can attempt this reservation once. A duplicate, partial write or uncertain result requires reconciliation. The worker must still verify the admitted category policy before encryption and payload storage.
