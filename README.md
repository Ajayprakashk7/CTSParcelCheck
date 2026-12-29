# CTSParcelCheck

Compare a planned classic SAP CTS transport parcel's detached source and destination **before import**, using actual bytes rather than trusting names or sizes. No SAP system access, credentials, RFC, GUI, SAP tools, remote copy, imports, network, or command execution.

A classic released request such as synthetic `QZ9K123456` can be associated with `cofiles/K123456.QZ9` and `data/R123456.QZ9`. A misplaced, missing, unexpected or corrupted file is a pre-import transfer problem. The checker refuses unplanned files, and a private source receipt allows detecting same-size byte changes after handoff.

This is not an SAP health monitor, transport manager, authenticity-of-origin guarantee, dependency analysis, or proof an import will succeed. CTS/TMS remains the authority for import checks, queue order, target/client, permissions, approval, dependencies, source authenticity and return codes. See [research and boundaries](docs/RESEARCH.md).

## Install

Requires Python 3.11+ on macOS or Linux with directory-descriptor, no-follow and local file ACL inspection support. Windows and other platforms are not supported. The CLI has no runtime dependencies.

From a trusted release's wheel (when published), installed outside your work parcel:

```sh
python3 -m venv /absolute/private/path/tool-env
. /absolute/private/path/tool-env/bin/activate
python -m pip install --no-index --no-deps /path/to/ctsparcelcheck-0.1.0-py3-none-any.whl
python -m pip check
ctsparcelcheck --version
```

Or from a trusted checkout, without installing:

```sh
python3 -B -m ctsparcelcheck --help
python3 -B examples/demo.py
python3 -m unittest discover -s tests -v
```

No PyPI upload or global Python installation is implied. Source build instructions appear in [CONTRIBUTING](CONTRIBUTING.md).

## Intended workflow

Use only separately authorized, quiescent copies in a dedicated local private workspace **outside the Git repository**. It is your responsibility to obtain approved exports and the correct expected request plan; do not connect to/scan a live SAP transport directory. Do not run against another party's confidential data without their authorization. Never publish real transport files or identifiers.

1. Securely obtain the independently approved list of classic numeric requests in the precise order to bind to this receipt. Write a UTF-8 JSON plan, e.g. the entirely invented example below:

   ```json
   {"schema": 1, "requests": ["QZ9K123456", "QZ9K123457"]}
   ```

   Record the plan outside the parcel and restrict its file mode to owner-only (e.g. use a private workspace with umask 077). Request IDs must be uppercase, three-character source SID (first character A–Z; remainder A–Z/0–9), K, six ASCII digits. Nonclassic formats are outside the supported contract.
2. Place the **authorized detached source copy** in a dedicated directory containing exactly two directories, `cofiles` and `data`: exactly one `Knnnnnn.SID` and `Rnnnnnn.SID` for each expected request in their respective directories. Other filenames, hidden files, unrelated directories or archive formats are not accepted. Do not remove files from an actual SAP directory to satisfy the checker; prepare a detached copy instead.
3. Place the intended destination staging copy in its own equivalent detached directory. Do not run on a source/destination that changes during the check.
4. Create a new key per handoff, and capture the trusted source. All control files must be outside the bundle, owned by your local account and private. Use actual physical paths: symlink path components (including macOS `/tmp` or `/var` aliases) are denied; use the canonical physical path before invocation, such as `pwd -P` from the intended directory.

   ```sh
   ctsparcelcheck keygen --key /private/work/handoff.key
   ctsparcelcheck capture --bundle /private/work/source-copy \
     --plan /private/work/plan.json --key /private/work/handoff.key \
     --receipt /private/work/source.receipt
   ```

5. At the receiving end, verify with the same intended plan, privately protected source receipt and key, using the authorized destination staging copy. Separate organizations must use their independently approved secure transfer mechanism. Do not send the key alongside an untrusted public parcel, or publish the receipt.

   ```sh
   ctsparcelcheck verify --bundle /private/work/destination-copy \
     --plan /private/work/plan.json --key /private/work/handoff.key \
     --receipt /private/work/source.receipt
   ```

6. Inspect any reported slot privately against the same exact plan. Slot 1 is the first request in that plan; role `cofiles` or `data` tells which file is affected. Do not infer or repair, replace, or import any transport using this tool. Once verification is complete, continue the normal authorized SAP change-control process.

### Output and exit codes

All normal results are one JSON object on stdout; reports intentionally exclude source paths, request IDs, filenames, contents, sizes, raw content digests, receipt authentication tags and key. Request counts, slot positions and statuses still reveal limited operational metadata. Review before external sharing.

| Code | Meaning |
|---|---|
| 0 | New private key created, source captured, or exact planned destination byte match observed |
| 1 | Structural or byte mismatch; review the reported ordinal slots (captures never emit a receipt on a mismatch) |
| 2 | Invalid or unsupported input, permission/resource/IO failure, malformed or untrusted receipt, potentially changing input, or incomplete validation; treat as blocked |

A matching result looks like this (synthetic):

```json
{"file_count":4,"findings":[],"request_count":2,"schema":1,"status":"match"}
```

Same-size corruption example:

```json
{"file_count":4,"findings":[{"issue":"bytes-changed","role":"data","slot":1}],"request_count":2,"schema":1,"status":"mismatch"}
```

Default output intentionally omits raw filesystem errors; consult your trusted private workspace if `input-or-output-unavailable` occurs.

## Security and scope

* HMAC-SHA256 binds the ordered plan and each member's bytes, role and ordinal slot under your 32-byte random local key. A receipt includes keyed tags and a MAC; it lets a holder verify data against the recorded source, **not** authenticate an SAP system, operator or approved change. A person with the key can forge receipts. Reused key/plan pairs are linkable; old valid receipts can be replayed. Make a fresh key and trusted receipt each handoff, guard key/receipt provenance, securely retain them only per applicable policy. No claim of anonymization.
* Receipts and keys use exclusive creation, not overwrite; optionally use a new path if an attempted write fails. A failed write or crash may leave an empty or partial file; do not consider any output valid if the command returned nonzero. Key/plan/receipt reading rejects group/other mode bits, nonowner inputs, links and nonregular files. Private controls with extended ACLs are refused: on macOS, the descriptor-based extended ACL lookup must confirm absence; on Linux, lookup of the POSIX access ACL xattr must confirm absence. A mode of 0600 alone does not prove privacy (macOS inherited ACLs can grant access). If ACL inspection is unsupported or fails, the command blocks. This is not a privacy guarantee on network filesystems, non-POSIX ACL systems, or arbitrary mounts; use a trusted local private workspace.
* Scans use descriptor-relative no-follow operations, explicit bounds (1,000 requests; 32 KiB plan, 512 KiB receipt; 1 GiB per nonempty regular member, 4 GiB total, bounded directory entry count), no content execution, no archives, no network, and metadata/inventory rechecks for ordinary concurrent changes. Control-file identities are rechecked across scans; newly written outputs are read back and checked against the requested pathname before success. These are **not atomic** snapshots or a sandbox against hostile concurrent writers. Run on quiescent detached copies that only trusted operators can modify. Files with multiple hard links, symlinks, special nodes, unexpected case or aliases are not accepted.
* The `cofiles` files describe transport steps and statuses and may legitimately change during processing. Compare only intended byte-for-byte detached copies **before** import or status updates. A different later cofile does not prove corruption.
* A valid byte match does not prove completeness beyond the user-supplied plan or identify source authenticity, import ordering, dependency correctness, content validity, cryptographic signing by SAP, business approval, target/client appropriateness, or readiness to import.
* Do not upload or commit customer/employer information, real plans, keys, receipts, cofiles, datafiles, logs, credentials, screenshots, or metadata. Fixtures here are entirely synthetic. See [SECURITY](SECURITY.md).

Independent community adoption is not yet established. SAP is a trademark of SAP SE or its affiliates; this independent project is neither affiliated with nor approved by SAP.
