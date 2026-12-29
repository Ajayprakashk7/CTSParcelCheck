# Changelog

## 0.1.0

- Offline classic numeric SAP CTS K/R staging pair inventory.
- Private HMAC-authenticated source receipts and destination byte comparison.
- Ordinal, redacted JSON result and explicit fail-closed exit codes.
- Dependency-free Python CLI, synthetic full-flow demo, hostile-input regressions, wheel/sdist build and CI.
- Explicit limitations: detached pre-import copies only, not live SAP or import approval.

- Reject inherited or existing extended ACLs on private control files, and fail closed if ACL inspection cannot establish absence.
- Check output mode, bytes and requested pathname after writing; revalidate control-file identities across each parcel scan.
