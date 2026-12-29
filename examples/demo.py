"""Complete synthetic handoff; never uses real SAP files."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cli", type=Path, help="installed trusted CLI path, for packaging smoke")
    args = p.parse_args()
    cli = [str(args.cli.resolve())] if args.cli else [sys.executable, "-B", "-m", "ctsparcelcheck"]
    with tempfile.TemporaryDirectory() as work:
        private = Path(work).resolve()
        source=private/"source"; destination=private/"destination"
        (source/"cofiles").mkdir(parents=True); (source/"data").mkdir()
        (source/"cofiles"/"K123456.QZ9").write_bytes(b"synthetic cofile, not SAP content")
        (source/"data"/"R123456.QZ9").write_bytes(b"synthetic data, not SAP content")
        shutil.copytree(source,destination)
        plan=private/"plan.json"; key=private/"key"; receipt=private/"source.receipt"
        plan.write_text('{"schema":1,"requests":["QZ9K123456"]}')
        plan.chmod(0o600)
        def run(arguments, expected):
            out=subprocess.run(cli+list(map(str,arguments)),cwd=private if args.cli else ROOT,
                               capture_output=True,text=True,timeout=30)
            if out.returncode!=expected or out.stderr:
                raise RuntimeError(f"unexpected exit {out.returncode}, expected {expected}")
            result=json.loads(out.stdout)
            assert "QZ9" not in out.stdout and str(private) not in out.stdout
            return result
        run(["keygen","--key",key],0)
        def verify(bundle, expected, command="verify"):
            return run([command,"--bundle",bundle,"--plan",plan,"--key",key,"--receipt",receipt],expected)
        assert verify(source,0,"capture")["status"]=="captured"
        print("valid:",json.dumps(verify(destination,0),sort_keys=True))
        target=destination/"data"/"R123456.QZ9"; original=target.read_bytes()
        target.write_bytes(b"X"+original[1:])
        print("same-size changed:",json.dumps(verify(destination,1),sort_keys=True))
        target.write_bytes(original)
        (destination/"cofiles"/"K123456.QZ9").unlink()
        print("missing cofile:",json.dumps(verify(destination,1),sort_keys=True))
        receipt.write_bytes(b"invalid")
        print("invalid receipt:",json.dumps(verify(destination,2),sort_keys=True))
        print("Synthetic handoff PASS: valid=0; same-size changed=1; missing cofile=1; invalid receipt=2")
if __name__=="__main__":
    main()
