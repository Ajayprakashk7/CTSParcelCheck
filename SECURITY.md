# Security

This tool is offline, read-only toward the explicitly supplied parcel, and never executes payloads. It only creates new local private key/receipt files at operator-specified locations outside parcels. It cannot ensure that a chosen directory is not live; operators must only provide separately authorized detached copies.

No SAP or employer/customer content has been used for this project's tests. Treat actual transport files and related metadata as confidential. Never include real files/IDs, keys, receipts, screenshots, paths, user names or data in bug reports or CI. Use the synthetic generator and change it to reproduce an issue.

The default report contains only a schema version, status, counts/slot positions/roles and finite issue codes. Counts and even ordinal findings may disclose operational metadata; review before sharing. A receipt contains keyed HMAC tags (not raw SHA-256 content hashes or names), and remains sensitive/linkable. The key holder can forge or reproduce tags; possession and correct receipt provenance matter. No replay prevention, signature from an SAP authority, encryption, absolute anonymity, remote attestation, or atomicity is implied.

Use a trusted private directory and quiescent copies. Descriptor-relative no-follow opens, single-link checks, size/count bounds and metadata rechecks reduce ordinary failure modes but do not defend against a hostile local process with equivalent rights. Never elevate privilege. Use a new key per handoff; protect all control files and trusted plan separately. Do not run on arbitrary or live SAP directories. No watch, delete, overwrite, import, transfer or repair is performed.

To report a vulnerability use the repository private vulnerability reporting feature if available, or contact the maintainer privately without disclosing sensitive records; provide an invented minimal reproduction. Do not send credentials or logs.
