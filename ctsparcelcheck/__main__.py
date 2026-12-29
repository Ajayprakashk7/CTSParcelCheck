"""Offline classic SAP CTS staging-parcel byte-custody checker."""
import argparse
import errno
import hashlib
import hmac
import json
import os
import re
import stat
import sys
from contextlib import contextmanager

from . import __version__ as VERSION
MAX_REQUESTS = 1000
MAX_PLAN = 32 * 1024
MAX_RECEIPT = 512 * 1024
MAX_FILE = 1024**3
MAX_TOTAL = 4 * 1024**3
REQUEST = re.compile(r"[A-Z][A-Z0-9]{2}K[0-9]{6}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
ROLES = ("cofiles", "data")
PREFIX = {"cofiles": "K", "data": "R"}

class InputError(Exception):
    """A safely reportable error code, not a raw input exception."""

def require(condition, issue):
    if not condition:
        raise InputError(issue)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate-json-key")
        result[key] = value
    return result

def bad_constant(_):
    raise InputError("invalid-json")

def decode(data):
    try:
        return json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique,
                          parse_constant=bad_constant)
    except (ValueError, RecursionError, UnicodeError):
        raise InputError("invalid-json") from None

def strict_keys(value, fields, error):
    require(isinstance(value, dict) and set(value) == set(fields), error)

def mark(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)

def os_supported():
    return (sys.platform in ("darwin", "linux") and os.name == "posix" and hasattr(os, "O_NOFOLLOW") and
            hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NONBLOCK") and
            os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd and
            os.scandir in os.supports_fd and os.stat in os.supports_follow_symlinks)

@contextmanager
def directory(path):
    # Walk components with dir_fd, not through symbolic links. Caller supplies
    # explicit detached copies, never a live transport directory.
    path = os.fspath(path)
    require(".." not in path.split("/"), "parent-path-component")
    abs_path = os.path.abspath(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in abs_path.split("/"):
            if not part:
                continue
            nxt = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        yield fd
    finally:
        os.close(fd)

@contextmanager
def parent_file(path):
    path = os.fspath(path)
    dirname, name = os.path.split(path)
    require(name not in ("", ".", ".."), "invalid-file-path")
    with directory(dirname or ".") as fd:
        yield fd, name

def private_permissions(fd, record):
    require(not (record.st_mode & 0o077) and record.st_uid == os.getuid(),
            "private-file-permissions")
    # macOS extended ACLs can grant access even when POSIX mode is 0600.
    # Refuse any extended ACL rather than attempting to interpret it.
    if sys.platform == "darwin":
        try:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            get_acl = libc.acl_get_fd_np
            get_acl.argtypes = [ctypes.c_int, ctypes.c_int]
            get_acl.restype = ctypes.c_void_p
            free_acl = libc.acl_free
            free_acl.argtypes = [ctypes.c_void_p]
            free_acl.restype = ctypes.c_int
            ctypes.set_errno(0)
            acl = get_acl(fd, 0x00000100)  # Darwin ACL_TYPE_EXTENDED.
            error = ctypes.get_errno()
        except (ImportError, AttributeError, OSError, TypeError, ValueError):
            raise InputError("private-file-acl-unavailable") from None
        if acl:
            try:
                raise InputError("private-file-extended-acl")
            finally:
                free_acl(acl)
        # Darwin reports ENOENT when the file has no extended ACL.
        require(error == errno.ENOENT, "private-file-acl-unavailable")
    elif sys.platform == "linux":
        try:
            os.getxattr(fd, "system.posix_acl_access")
        except OSError as exc:
            # ENODATA means the named access ACL does not exist. Unsupported
            # or other errors cannot prove absence; refuse rather than infer.
            require(exc.errno == errno.ENODATA, "private-file-acl-unavailable")
        except (AttributeError, TypeError):
            raise InputError("private-file-acl-unavailable") from None
        else:
            raise InputError("private-file-extended-acl")

@contextmanager
def regular(fd, name, limit, *, private=False):
    pre = os.stat(name, dir_fd=fd, follow_symlinks=False)
    require(stat.S_ISREG(pre.st_mode) and pre.st_nlink == 1, "nonregular-or-linked-input")
    require(0 <= pre.st_size <= limit, "input-size-limit")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    raw = os.open(name, flags, dir_fd=fd)
    try:
        start = os.fstat(raw)
        require(mark(start) == mark(pre), "input-changed")
        if private:
            private_permissions(raw, start)
        yield raw, start
        require(mark(os.fstat(raw)) == mark(start) == mark(os.stat(name, dir_fd=fd,
                                                                  follow_symlinks=False)), "input-changed")
        if private:
            private_permissions(raw, os.fstat(raw))
    finally:
        os.close(raw)

def read_file(path, limit, *, private=False, controls=None):
    with parent_file(path) as (fd, name):
        with regular(fd, name, limit, private=private) as (raw, start):
            result = bytearray()
            while len(result) <= limit:
                data = os.read(raw, min(1024**2, limit + 1 - len(result)))
                if not data:
                    break
                result.extend(data)
            require(len(result) == start.st_size and len(result) <= limit, "input-changed")
        if controls is not None:
            controls.append((path, limit, mark(start)))
        return bytes(result)

def recheck_controls(controls):
    for path, limit, expected in controls:
        try:
            with parent_file(path) as (fd, name):
                with regular(fd, name, limit, private=True) as (_raw, record):
                    require(mark(record) == expected, "control-file-changed")
        except (InputError, OSError):
            raise InputError("control-file-changed") from None

def write_new(path, data):
    # Never replace an existing file, including a symbolic or hard link.
    with parent_file(path) as (fd, name):
        parent_id = mark(os.fstat(fd))[:2]
        raw = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                      0o600, dir_fd=fd)
        try:
            # Explicit owner read/write mode even under a restrictive umask.
            # No secret bytes are written before checking inherited ACLs.
            os.fchmod(raw, 0o600)
            created = os.fstat(raw)
            require(stat.S_ISREG(created.st_mode) and created.st_nlink == 1,
                    "output-changed")
            private_permissions(raw, created)
            require(mark(created) == mark(os.stat(name, dir_fd=fd,
                                                   follow_symlinks=False)), "output-changed")
            pending = memoryview(data)
            while pending:
                n = os.write(raw, pending)
                require(n > 0, "output-write-failed")
                pending = pending[n:]
            written = os.fstat(raw)
            os.fsync(raw)
            finished = os.fstat(raw)
            require(stat.S_ISREG(finished.st_mode) and finished.st_nlink == 1 and
                    finished.st_size == len(data) and mark(written) == mark(finished),
                    "output-changed")
            os.lseek(raw, 0, os.SEEK_SET)
            readback = bytearray()
            while len(readback) <= len(data):
                part = os.read(raw, min(1024**2, len(data) + 1 - len(readback)))
                if not part:
                    break
                readback.extend(part)
            require(hmac.compare_digest(readback, data) and mark(os.fstat(raw)) == mark(finished),
                    "output-changed")
            private_permissions(raw, finished)
            require(mark(finished) == mark(os.stat(name, dir_fd=fd,
                                                   follow_symlinks=False)), "output-changed")
            # Re-open the named parent path to detect a directory rename/rebind.
            with parent_file(path) as (reopened, entry):
                require(mark(os.fstat(reopened))[:2] == parent_id and
                        mark(os.stat(entry, dir_fd=reopened, follow_symlinks=False)) ==
                        mark(finished), "output-changed")
        finally:
            # An error may leave an empty or partial file; do not unlink a
            # pathname that may have been replaced by another process.
            os.close(raw)

def outside_bundle(bundle, control_paths):
    absolute = os.path.abspath(bundle)
    require(absolute != "/", "invalid-bundle-root")
    with directory(bundle) as fd:
        identity = mark(os.fstat(fd))[:2]
    for control in control_paths:
        current = os.path.dirname(os.path.abspath(control))
        while True:
            with directory(current) as fd:
                require(mark(os.fstat(fd))[:2] != identity, "control-file-inside-bundle")
            if current == "/":
                break
            current = os.path.dirname(current)

def read_plan(path, controls=None):
    value = decode(read_file(path, MAX_PLAN, private=True, controls=controls))
    strict_keys(value, ["schema", "requests"], "invalid-plan")
    require(type(value["schema"]) is int and value["schema"] == 1, "invalid-plan")
    ids = value["requests"]
    require(isinstance(ids, list) and 1 <= len(ids) <= MAX_REQUESTS and
            all(isinstance(i, str) and REQUEST.fullmatch(i) for i in ids), "unsupported-request-id")
    require(len(set(ids)) == len(ids), "duplicate-request-id")
    return ids

def get_key(path, controls=None):
    key = read_file(path, 32, private=True, controls=controls)
    require(len(key) == 32, "invalid-key-length")
    return key

def tag(key, domain, value):
    return hmac.new(key, domain + b"\0" + canonical(value), hashlib.sha256).hexdigest()

def names_for(ids, role):
    return {PREFIX[role] + request[4:] + "." + request[:3]: slot
            for slot, request in enumerate(ids, 1)}

def listing(fd, limit):
    names = set()
    with os.scandir(fd) as rows:
        for row in rows:
            require(len(names) < limit, "directory-entry-limit")
            names.add(row.name)
    return names

def hash_member(fd, name, key, plan_tag, role, slot, total):
    with regular(fd, name, MAX_FILE) as (raw, start):
        require(start.st_size > 0, "empty-member")
        require(total + start.st_size <= MAX_TOTAL, "total-byte-limit")
        content = hmac.new(key, b"ctsparcelcheck-file-v1\0" +
                           canonical([plan_tag, role, slot]) + b"\0", hashlib.sha256)
        size = 0
        while True:
            data = os.read(raw, 1024**2)
            if not data:
                break
            size += len(data)
            require(size <= start.st_size and total + size <= MAX_TOTAL, "member-size-changed")
            content.update(data)
        require(size == start.st_size, "member-size-changed")
        return content.hexdigest(), mark(start), size

def scan(bundle, ids, key):
    result = []
    findings = []
    total = 0
    physical = set()
    final_checks = {}
    plan_tag = tag(key, b"ctsparcelcheck-plan-v1", ids)
    with directory(bundle) as root:
        outer_mark = mark(os.fstat(root))
        outer = listing(root, MAX_REQUESTS * 2 + 2)
        if outer != set(ROLES):
            return [], [{"issue": "bundle-layout-mismatch"}]
        for role in ROLES:
            raw = os.open(role, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
            try:
                dir_mark = mark(os.fstat(raw))
                expected = names_for(ids, role)
                observed = listing(raw, MAX_REQUESTS * 2 + 1)
                missing = set(expected) - observed
                extras = observed - set(expected)
                if extras:
                    findings.append({"issue": "unexpected-member-count", "role": role,
                                     "count": len(extras)})
                for name in sorted(missing, key=expected.__getitem__):
                    findings.append({"issue": "missing-member", "role": role,
                                     "slot": expected[name]})
                marks = {}
                for name in sorted(set(expected) & observed, key=expected.__getitem__):
                    slot = expected[name]
                    value, entry_mark, size = hash_member(raw, name, key, plan_tag, role, slot, total)
                    total += size
                    require(entry_mark[:2] not in physical, "aliased-members")
                    physical.add(entry_mark[:2])
                    marks[name] = entry_mark
                    result.append({"role": role, "slot": slot, "tag": value})
                require(listing(raw, MAX_REQUESTS * 2 + 1) == observed and
                        mark(os.fstat(raw)) == dir_mark and
                        mark(os.stat(role, dir_fd=root, follow_symlinks=False)) == dir_mark,
                        "bundle-changed")
                for name, old in marks.items():
                    require(mark(os.stat(name, dir_fd=raw, follow_symlinks=False)) == old, "bundle-changed")
                final_checks[role] = (dir_mark, observed, marks)
            finally:
                os.close(raw)
        # Recheck earlier roles after scanning the later role. This catches
        # ordinary concurrent modifications but is not an atomic snapshot.
        for role, (dir_mark, observed, marks) in final_checks.items():
            raw = os.open(role, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
            try:
                require(mark(os.fstat(raw)) == dir_mark and
                        listing(raw, MAX_REQUESTS * 2 + 1) == observed, "bundle-changed")
                for name, old in marks.items():
                    require(mark(os.stat(name, dir_fd=raw, follow_symlinks=False)) == old, "bundle-changed")
            finally:
                os.close(raw)
        require(listing(root, MAX_REQUESTS * 2 + 2) == outer and
                mark(os.fstat(root)) == outer_mark, "bundle-changed")
        with directory(bundle) as reopened:
            require(mark(os.fstat(reopened)) == outer_mark, "bundle-changed")
    return result, findings

def seal(ids, rows, key):
    body = {"schema": 1, "plan_tag": tag(key, b"ctsparcelcheck-plan-v1", ids), "files": rows}
    return {**body, "mac": tag(key, b"ctsparcelcheck-receipt-v1", body)}

def load_receipt(path, ids, key, controls=None):
    receipt = decode(read_file(path, MAX_RECEIPT, private=True, controls=controls))
    strict_keys(receipt, ["schema", "plan_tag", "files", "mac"], "invalid-receipt")
    require(type(receipt["schema"]) is int and receipt["schema"] == 1, "invalid-receipt")
    for field in ("plan_tag", "mac"):
        require(isinstance(receipt[field], str) and HEX.fullmatch(receipt[field]), "invalid-receipt")
    rows = receipt["files"]
    require(isinstance(rows, list) and len(rows) == len(ids) * 2, "invalid-receipt")
    for row, (role, slot) in zip(rows, [(r, i) for r in ROLES for i in range(1, len(ids)+1)]):
        strict_keys(row, ["role", "slot", "tag"], "invalid-receipt")
        require(row["role"] == role and type(row["slot"]) is int and row["slot"] == slot and
                isinstance(row["tag"], str) and HEX.fullmatch(row["tag"]), "invalid-receipt")
    body = {k: receipt[k] for k in ("schema", "plan_tag", "files")}
    require(hmac.compare_digest(tag(key, b"ctsparcelcheck-receipt-v1", body), receipt["mac"]),
            "receipt-authentication-failed")
    require(hmac.compare_digest(tag(key, b"ctsparcelcheck-plan-v1", ids), receipt["plan_tag"]),
            "plan-mismatch")
    return rows

def report(status, **kwargs):
    print(json.dumps({"schema": 1, "status": status, **kwargs}, sort_keys=True))

class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse messages can echo raw arguments (paths/identifiers).
        report("error", issue="invalid-command-line")
        raise SystemExit(2)

def main(argv=None):
    parser = Parser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("keygen", help="create a new private 32-byte HMAC key")
    gen.add_argument("--key", required=True)
    for command in ("capture", "verify"):
        command_parser = sub.add_parser(command)
        for arg in ("bundle", "plan", "key", "receipt"):
            command_parser.add_argument("--" + arg, required=True)
    args = parser.parse_args(argv)
    try:
        require(os_supported(), "unsupported-os")
        if args.command == "keygen":
            write_new(args.key, os.urandom(32))
            report("key-created")
            return 0
        outside_bundle(args.bundle, (args.plan, args.key, args.receipt))
        controls = []
        ids = read_plan(args.plan, controls)
        key = get_key(args.key, controls)
        if args.command == "verify":
            before = load_receipt(args.receipt, ids, key, controls)
        rows, findings = scan(args.bundle, ids, key)
        recheck_controls(controls)
        if findings:
            report("mismatch", findings=findings)
            return 1
        if args.command == "capture":
            outside_bundle(args.bundle, (args.plan, args.key, args.receipt))
            write_new(args.receipt, canonical(seal(ids, rows, key)) + b"\n")
            recheck_controls(controls)
            report("captured", request_count=len(ids), file_count=len(rows))
            return 0
        for a, b in zip(before, rows):
            if not hmac.compare_digest(a["tag"], b["tag"]):
                findings.append({"issue": "bytes-changed", "role": b["role"], "slot": b["slot"]})
        report("mismatch" if findings else "match", request_count=len(ids),
               file_count=len(rows), findings=findings)
        return int(bool(findings))
    except InputError as exc:
        report("error", issue=str(exc))
        return 2
    except KeyboardInterrupt:
        report("error", issue="interrupted")
        return 2
    except (OSError, ValueError, OverflowError, UnicodeError, TypeError):
        report("error", issue="input-or-output-unavailable")
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
