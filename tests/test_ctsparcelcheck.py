import json
import io
import errno
import struct
from contextlib import redirect_stdout
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from ctsparcelcheck import __main__ as core

ROOT = Path(__file__).resolve().parents[1]

@unittest.skipUnless(core.os_supported(), "supported POSIX platform required")
class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name).resolve()
        self.src = self.base / "source"
        self.dst = self.base / "target"
        self.secret = "QZ9K123456"
        self.plan_value = {"schema": 1, "requests": [self.secret, "QZ9K123457"]}
        for role in ("cofiles", "data"):
            (self.src / role).mkdir(parents=True)
        for number in ("123456", "123457"):
            (self.src / "cofiles" / f"K{number}.QZ9").write_bytes(b"synthetic cofile\x00" + number.encode())
            (self.src / "data" / f"R{number}.QZ9").write_bytes(b"synthetic datafile\xff" + number.encode())
        shutil.copytree(self.src, self.dst)
        self.plan = self.base / "plan.json"
        self.key = self.base / "key"
        self.receipt = self.base / "receipt.json"
        self.write_plan(self.plan_value)
        self.assertEqual(self.cli("keygen", "--key", self.key)[0], 0)

    def tearDown(self):
        self.tmp.cleanup()

    def write_plan(self, value):
        self.plan.write_text(json.dumps(value), encoding="utf-8")
        self.plan.chmod(0o600)

    def cli(self, *args):
        outcome = subprocess.run([sys.executable, "-B", "-m", "ctsparcelcheck", *map(str,args)],
                                 cwd=ROOT, capture_output=True, text=True, timeout=5)
        self.assertEqual(outcome.stderr, "")
        self.assertNotIn(self.secret, outcome.stdout)
        self.assertNotIn(str(self.base), outcome.stdout)
        self.assertNotIn("QZ9", outcome.stdout)
        return outcome.returncode, json.loads(outcome.stdout)

    def call(self, command, bundle=None, receipt=None, key=None):
        return self.cli(command, "--bundle", bundle or (self.src if command=="capture" else self.dst),
                        "--plan", self.plan, "--key", key or self.key, "--receipt",
                        receipt or self.receipt)

    def baseline(self):
        self.assertEqual(self.call("capture")[0], 0)

    def tamper_receipt(self, fn):
        value=json.loads(self.receipt.read_text())
        fn(value)
        self.receipt.write_text(json.dumps(value))

    def test_valid_pairs_exact_match(self):
        self.baseline()
        self.assertEqual(self.call("verify"), (0, {"schema":1,"status":"match","request_count":2,
                                                  "file_count":4,"findings":[]}))
        raw=self.receipt.read_text()
        self.assertNotIn(self.secret, raw)
        self.assertNotIn("QZ9",raw)
        self.assertNotIn(str(self.base),raw)
        self.assertNotIn("synthetic",raw)
        self.assertNotIn(self.key.read_bytes().hex(),raw)
        self.assertEqual(self.key.stat().st_mode & 0o077, 0)
        self.assertEqual(self.receipt.stat().st_mode & 0o077, 0)

    def test_same_numeric_id_distinct_sids(self):
        self.write_plan({"schema":1,"requests":["QZ9K123456","QW9K123456"]})
        for tree in (self.src,self.dst):
            for role, prefix in (("cofiles","K"),("data","R")):
                (tree/role/(prefix+"123457.QZ9")).rename(tree/role/(prefix+"123456.QW9"))
        self.baseline()
        self.assertEqual(self.call("verify")[0],0)

    def test_receipt_uses_keyed_tags_not_raw_sha256(self):
        import hashlib
        self.baseline()
        raw=self.receipt.read_text()
        for role in ("cofiles","data"):
            for entry in (self.src/role).iterdir():
                self.assertNotIn(hashlib.sha256(entry.read_bytes()).hexdigest(),raw)
        self.assertEqual(len(json.loads(raw)["files"]),4)

    def test_missing_cofile(self):
        self.baseline()
        (self.dst/"cofiles"/"K123456.QZ9").unlink()
        status,out=self.call("verify")
        self.assertEqual(status,1)
        self.assertEqual(out["findings"],[{"issue":"missing-member","role":"cofiles","slot":1}])

    def test_missing_datafile_capture_cannot_emit(self):
        (self.src/"data"/"R123457.QZ9").unlink()
        self.assertEqual(self.call("capture")[0],1)
        self.assertFalse(self.receipt.exists())

    def test_extra_unrecognized_filename(self):
        self.baseline()
        (self.dst/"data"/"sensitive-raw-name").write_bytes(b"x")
        status,out=self.call("verify")
        self.assertEqual(status,1)
        self.assertEqual(out["findings"],[{"issue":"unexpected-member-count","role":"data","count":1}])
        self.assertNotIn("sensitive",json.dumps(out))

    def test_same_size_changed_data(self):
        self.baseline()
        p=self.dst/"data"/"R123456.QZ9"
        data=p.read_bytes()
        p.write_bytes(b"X"+data[1:])
        status,out=self.call("verify")
        self.assertEqual(status,1)
        self.assertEqual(out["findings"],[{"issue":"bytes-changed","role":"data","slot":1}])

    def test_swap_two_datafile_contents(self):
        self.baseline()
        a=self.dst/"data"/"R123456.QZ9"
        b=self.dst/"data"/"R123457.QZ9"
        x,y=a.read_bytes(),b.read_bytes()
        a.write_bytes(y); b.write_bytes(x)
        status,out=self.call("verify")
        self.assertEqual(status,1)
        self.assertEqual([x["slot"] for x in out["findings"]],[1,2])

    def test_changed_cofile_detected_scope_preimport_only(self):
        self.baseline()
        p=self.dst/"cofiles"/"K123456.QZ9"
        p.write_bytes(p.read_bytes()+b"status update")
        self.assertEqual(self.call("verify")[0],1)

    def test_empty_datafile(self):
        (self.src/"data"/"R123456.QZ9").write_bytes(b"")
        self.assertEqual(self.call("capture"),(2,{"schema":1,"status":"error","issue":"empty-member"}))
        self.assertFalse(self.receipt.exists())

    def test_nonregular_fifo_no_hang(self):
        p=self.src/"data"/"R123456.QZ9"
        p.unlink(); os.mkfifo(p)
        self.assertEqual(self.call("capture")[0],2)

    def test_symlink_file_denied(self):
        p=self.src/"data"/"R123456.QZ9"
        p.unlink(); p.symlink_to(self.dst/"data"/p.name)
        self.assertEqual(self.call("capture")[0],2)

    def test_hardlink_denied(self):
        p=self.src/"data"/"R123456.QZ9"
        p.unlink(); os.link(self.dst/"data"/p.name,p)
        self.assertEqual(self.call("capture")[0],2)

    def test_symlink_root_denied(self):
        link=self.base/"link"; link.symlink_to(self.src, target_is_directory=True)
        self.assertEqual(self.call("capture",bundle=link)[0],2)

    def test_symlink_intermediate_denied(self):
        parent=self.base/"parent"; parent.mkdir()
        link=parent/"link"; link.symlink_to(self.base,target_is_directory=True)
        self.assertEqual(self.call("capture",bundle=link/"source")[0],2)

    def test_symlink_role_denied(self):
        shutil.rmtree(self.src/"cofiles")
        (self.src/"cofiles").symlink_to(self.dst/"cofiles", target_is_directory=True)
        self.assertEqual(self.call("capture")[0],2)

    def test_unexpected_outer_member(self):
        (self.src/"unrelated").write_bytes(b"x")
        self.assertEqual(self.call("capture"),(1,{"schema":1,"status":"mismatch",
                                                 "findings":[{"issue":"bundle-layout-mismatch"}]}))

    def test_wrong_case_filename(self):
        p=self.src/"data"/"R123456.QZ9"
        hold=self.src/"data"/"temp"
        p.rename(hold); hold.rename(p.with_name("r123456.QZ9"))
        self.assertEqual(self.call("capture")[0],1)

    def test_duplicate_plan_requests(self):
        self.write_plan({"schema":1,"requests":[self.secret,self.secret]})
        self.assertEqual(self.call("capture")[1]["issue"],"duplicate-request-id")

    def test_unknown_plan_version_or_field(self):
        for value in ({"schema":True,"requests":[self.secret]}, {"schema":2,"requests":[self.secret]},
                      {"schema":1,"requests":[self.secret],"unrecognized":"secret"}):
            self.write_plan(value)
            self.assertEqual(self.call("capture")[0],2)

    def test_invalid_plan_id_path_injection(self):
        for ident in ("../QZ9K123456","QZ9K123ABC","qz9K123456", "QZ9K１２３４５６"):
            self.write_plan({"schema":1,"requests":[ident]})
            self.assertEqual(self.call("capture")[1]["issue"],"unsupported-request-id")

    def test_duplicate_json_keys(self):
        self.plan.write_text('{"schema":1,"schema":1,"requests":["QZ9K123456"]}')
        self.assertEqual(self.call("capture")[1]["issue"],"duplicate-json-key")

    def test_order_changed_receipt_rejected(self):
        self.baseline()
        self.write_plan({"schema":1,"requests":list(reversed(self.plan_value["requests"]))})
        self.assertEqual(self.call("verify")[1]["issue"],"plan-mismatch")

    def test_wrong_key_receipt_rejected(self):
        self.baseline(); other=self.base/"otherkey"
        self.assertEqual(self.cli("keygen","--key",other)[0],0)
        self.assertEqual(self.call("verify",key=other)[1]["issue"],"receipt-authentication-failed")

    def test_tampered_tag_rejected(self):
        self.baseline()
        self.tamper_receipt(lambda x:x["files"][0].update(tag="0"*64))
        self.assertEqual(self.call("verify")[1]["issue"],"receipt-authentication-failed")

    def test_receipt_duplicate_slot_rejected(self):
        self.baseline()
        self.tamper_receipt(lambda x:x["files"].__setitem__(1,x["files"][0]))
        self.assertEqual(self.call("verify")[1]["issue"],"invalid-receipt")

    def test_invalid_receipt_schema(self):
        self.baseline()
        self.tamper_receipt(lambda x:x.update(schema=True))
        self.assertEqual(self.call("verify")[1]["issue"],"invalid-receipt")

    def test_key_plan_receipt_permissions_required(self):
        self.key.chmod(0o644)
        self.assertEqual(self.call("capture")[1]["issue"],"private-file-permissions")
        self.key.chmod(0o600)
        self.plan.chmod(0o644)
        self.assertEqual(self.call("capture")[1]["issue"],"private-file-permissions")
        self.plan.chmod(0o600)
        self.baseline()
        self.receipt.chmod(0o644)
        self.assertEqual(self.call("verify")[1]["issue"],"private-file-permissions")

    def test_existing_output_never_overwritten(self):
        self.baseline()
        before=self.receipt.read_bytes()
        self.assertEqual(self.call("capture")[0],2)
        self.assertEqual(self.receipt.read_bytes(),before)
        old=self.key.read_bytes()
        self.assertEqual(self.cli("keygen","--key",self.key)[0],2)
        self.assertEqual(self.key.read_bytes(),old)

    def test_output_symlink_never_followed(self):
        p=self.base/"link"; sentinel=self.base/"sentinel"
        sentinel.write_bytes(b"untouched"); p.symlink_to(sentinel)
        self.assertEqual(self.call("capture",receipt=p)[0],2)
        self.assertEqual(sentinel.read_bytes(),b"untouched")

    def test_control_file_inside_bundle_denied(self):
        self.assertEqual(self.call("capture",receipt=self.src/"cofiles"/"receipt.json")[1]["issue"],
                         "control-file-inside-bundle")

    def test_case_alias_control_file_inside_bundle_denied(self):
        alias=self.base/"SOURCE"
        if not alias.exists():
            self.skipTest("case-sensitive filesystem")
        self.assertEqual(self.call("capture",receipt=alias/"cofiles"/"receipt.json")[1]["issue"],
                         "control-file-inside-bundle")

    def test_size_bound_enforced_before_read(self):
        ids=core.read_plan(self.plan)
        with mock.patch.object(core,"MAX_FILE",4):
            with self.assertRaisesRegex(core.InputError,"input-size-limit"):
                core.scan(self.src,ids,core.get_key(self.key))

    def test_total_size_bound_enforced(self):
        ids=core.read_plan(self.plan)
        with mock.patch.object(core,"MAX_TOTAL",30):
            with self.assertRaisesRegex(core.InputError,"total-byte-limit"):
                core.scan(self.src,ids,core.get_key(self.key))

    def test_directory_limit_enforced(self):
        with core.directory(self.src/"data") as fd:
            with self.assertRaisesRegex(core.InputError,"directory-entry-limit"):
                core.listing(fd,1)

    def test_mutation_during_read_fails_closed(self):
        ids=core.read_plan(self.plan); key=core.get_key(self.key)
        original=core.hash_member
        first=True
        def mutate(fd,name,k,p,r,s,t):
            nonlocal first
            result=original(fd,name,k,p,r,s,t)
            if first:
                first=False
                (self.src/r/name).write_bytes(b"changed")
            return result
        with mock.patch.object(core,"hash_member",side_effect=mutate):
            with self.assertRaisesRegex(core.InputError,"bundle-changed"):
                core.scan(self.src,ids,key)

    def test_earlier_role_mutation_during_later_role(self):
        ids=core.read_plan(self.plan); key=core.get_key(self.key)
        original=core.hash_member
        def mutate(fd,name,k,p,r,s,t):
            result=original(fd,name,k,p,r,s,t)
            if r=="data":
                (self.src/"cofiles"/"K123456.QZ9").write_bytes(b"changed")
            return result
        with mock.patch.object(core,"hash_member",side_effect=mutate):
            with self.assertRaisesRegex(core.InputError,"bundle-changed"):
                core.scan(self.src,ids,key)

    @unittest.skipUnless(sys.platform == "darwin", "Darwin extended ACL")
    def test_inherited_world_read_acl_blocks_output_before_bytes(self):
        parent=self.base/"acl-parent"
        parent.mkdir()
        subprocess.run(["chmod","+a","everyone allow read,file_inherit",str(parent)],check=True)
        target=parent/"key"
        code,out=self.cli("keygen","--key",target)
        self.assertEqual(code,2)
        self.assertEqual(out["issue"],"private-file-extended-acl")
        self.assertEqual(target.stat().st_size,0)

    @unittest.skipUnless(sys.platform == "darwin", "Darwin extended ACL")
    def test_existing_private_mode_but_acl_read_grant_blocks_key(self):
        subprocess.run(["chmod","+a","everyone allow read",str(self.key)],check=True)
        self.assertEqual(self.key.stat().st_mode & 0o777,0o600)
        code,out=self.call("capture")
        self.assertEqual(code,2)
        self.assertEqual(out["issue"],"private-file-extended-acl")
        self.assertFalse(self.receipt.exists())

    @unittest.skipUnless(sys.platform == "darwin", "Darwin extended ACL")
    def test_inherited_world_read_acl_blocks_receipt_before_bytes(self):
        parent=self.base/"acl-parent"
        parent.mkdir()
        subprocess.run(["chmod","+a","everyone allow read,file_inherit",str(parent)],check=True)
        target=parent/"receipt"
        code,out=self.call("capture",receipt=target)
        self.assertEqual(code,2)
        self.assertEqual(out["issue"],"private-file-extended-acl")
        self.assertEqual(target.stat().st_size,0)

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os,"setxattr"), "Linux POSIX ACL")
    def test_linux_named_access_acl_even_masked_blocks_private_key(self):
        # Linux POSIX access ACL xattr: 0x02 version; named user entry,
        # zero group mask. Mode remains 0600, but refuse all access ACLs.
        ident=12345 if os.getuid()!=12345 else 12346
        entries=[(0x01,6,0xffffffff),(0x02,4,ident),(0x04,0,0xffffffff),
                 (0x10,0,0xffffffff),(0x20,0,0xffffffff)]
        acl=struct.pack("<I",2)+b"".join(struct.pack("<HHI",*x) for x in entries)
        try:
            os.setxattr(self.key,"system.posix_acl_access",acl)
        except OSError as exc:
            if exc.errno in (errno.ENOTSUP,errno.EOPNOTSUPP):
                self.skipTest("filesystem does not support POSIX ACL")
            raise
        self.assertEqual(self.key.stat().st_mode & 0o777,0o600)
        code,out=self.call("capture")
        self.assertEqual(code,2)
        self.assertEqual(out["issue"],"private-file-extended-acl")

    @unittest.skipUnless(sys.platform == "linux", "Linux POSIX ACL")
    def test_linux_acl_inspection_unknown_error_fails_closed(self):
        fd=os.open(self.key,os.O_RDONLY)
        try:
            with mock.patch.object(core.os,"getxattr",side_effect=OSError(errno.ENOTSUP,"synthetic")):
                with self.assertRaisesRegex(core.InputError,"private-file-acl-unavailable"):
                    core.private_permissions(fd,os.fstat(fd))
        finally:
            os.close(fd)

    @unittest.skipUnless(sys.platform == "darwin", "Darwin ACL")
    def test_darwin_acl_inspection_unknown_error_fails_closed(self):
        import ctypes
        fd=os.open(self.key,os.O_RDONLY)
        try:
            with mock.patch.object(ctypes,"CDLL",side_effect=OSError("synthetic")):
                with self.assertRaisesRegex(core.InputError,"private-file-acl-unavailable"):
                    core.private_permissions(fd,os.fstat(fd))
        finally:
            os.close(fd)

    def test_output_same_size_corruption_during_fsync_blocks_success(self):
        path=self.base/"newkey"
        real_fsync=os.fsync
        def corrupt(fd):
            real_fsync(fd)
            path.write_bytes(b"Y"*32)
        with mock.patch.object(core.os,"fsync",side_effect=corrupt):
            with self.assertRaises((core.InputError,OSError)):
                core.write_new(path,b"X"*32)

    def test_output_renamed_during_write_cannot_report_success(self):
        path = self.base/"newkey"
        moved = self.base/"moved"
        real_fsync = os.fsync
        def rename(fd):
            real_fsync(fd)
            path.rename(moved)
        with mock.patch.object(core.os, "fsync", side_effect=rename):
            with self.assertRaises((core.InputError, OSError)):
                core.write_new(path, b"X"*32)
        self.assertFalse(path.exists())
        self.assertEqual(moved.read_bytes(), b"X"*32)

    def test_output_replaced_during_write_cannot_report_success(self):
        path = self.base/"newkey"
        moved = self.base/"moved"
        real_fsync = os.fsync
        def replace(fd):
            real_fsync(fd)
            path.rename(moved)
            path.write_bytes(b"not ours")
        with mock.patch.object(core.os, "fsync", side_effect=replace):
            with self.assertRaises((core.InputError, OSError)):
                core.write_new(path, b"X"*32)
        self.assertEqual(path.read_bytes(), b"not ours")

    def test_output_parent_rebound_during_write_cannot_report_success(self):
        parent = self.base/"output"
        parent.mkdir()
        path = parent/"key"
        real_fsync = os.fsync
        def replace_parent(fd):
            real_fsync(fd)
            parent.rename(self.base/"moved")
            parent.mkdir()
        with mock.patch.object(core.os, "fsync", side_effect=replace_parent):
            with self.assertRaises((core.InputError, OSError)):
                core.write_new(path, b"X"*32)
        self.assertFalse(path.exists())

    def test_output_hardlinked_during_write_cannot_report_success(self):
        path = self.base/"newkey"
        real_fsync = os.fsync
        def link(fd):
            real_fsync(fd)
            os.link(path, self.base/"other")
        with mock.patch.object(core.os, "fsync", side_effect=link):
            with self.assertRaises((core.InputError, OSError)):
                core.write_new(path, b"X"*32)

    def test_generated_key_has_owner_rw_under_restrictive_umask(self):
        path = self.base/"newkey"
        old_umask = os.umask(0o777)
        try:
            core.write_new(path, b"X"*32)
        finally:
            os.umask(old_umask)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.read_bytes(), b"X"*32)

    def direct_call(self, command):
        output=io.StringIO()
        with redirect_stdout(output):
            code=core.main([command,"--bundle",str(self.src if command=="capture" else self.dst),
                            "--plan",str(self.plan),"--key",str(self.key),"--receipt",str(self.receipt)])
        raw=output.getvalue()
        self.assertNotIn(self.secret,raw)
        self.assertNotIn(str(self.base),raw)
        return code,json.loads(raw)

    def test_changed_plan_during_scan_blocks_capture(self):
        original = core.scan
        def mutate(*args):
            result = original(*args)
            self.write_plan({"schema":1,"requests":[self.secret]})
            return result
        with mock.patch.object(core, "scan", side_effect=mutate):
            code,out=self.direct_call("capture")
        self.assertEqual(code,2)
        self.assertEqual(out["issue"],"control-file-changed")
        self.assertFalse(self.receipt.exists())

    def test_changed_key_during_scan_blocks_verify(self):
        self.baseline()
        original = core.scan
        def mutate(*args):
            result = original(*args)
            self.key.write_bytes(b"X"*32)
            return result
        with mock.patch.object(core, "scan", side_effect=mutate):
            code,out=self.direct_call("verify")
        self.assertEqual(code,2)
        self.assertEqual(out["issue"],"control-file-changed")

    def test_changed_receipt_during_scan_blocks_verify(self):
        self.baseline()
        original = core.scan
        def mutate(*args):
            result = original(*args)
            self.receipt.write_text("changed")
            return result
        with mock.patch.object(core, "scan", side_effect=mutate):
            code,out=self.direct_call("verify")
        self.assertEqual(code,2)
        self.assertEqual(out["issue"],"control-file-changed")

    def test_bad_command_cannot_echo_raw_argument(self):
        self.assertEqual(self.cli("QZ9K123456")[1]["issue"],"invalid-command-line")

    def test_invalid_json_constant(self):
        self.plan.write_text('{"schema":NaN,"requests":[]}')
        self.assertEqual(self.call("capture")[1]["issue"],"invalid-json")

if __name__=="__main__":
    unittest.main()
