"""Exact current Staff source/Reg source integration on private loopback TLS.

Does not assemble packages, change runtime artifact pins, sign, install or admit
a candidate. Historical package-backed tests still enforce their artifact pin.
"""
from hashlib import sha1,sha256
from pathlib import Path
import json
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
STAFF_TREE="dcab55190d6c7e561bb97ebafcccb03666cdd82c"

def main(staff,candidate,suite):
    if subprocess.check_output(["git","-C",str(staff),"rev-parse","HEAD^{tree}"],text=True).strip()!=STAFF_TREE:
        raise ValueError("Exact reviewed Staff source required")
    if subprocess.check_output(["git","-C",str(staff),"status","--porcelain"],text=True):
        raise ValueError("Clean Staff source required")
    entries=subprocess.check_output(["git","-C",str(staff),"ls-tree","-rz","HEAD","src"]).split(b"\0")
    expected=set()
    for entry in filter(None,entries):
        meta,name=entry.split(b"\t",1)
        mode,kind,digest=meta.decode().split()
        name=name.decode();path=staff/name
        if mode!="100644" or kind!="blob" or path.is_symlink() or not path.is_file():
            raise ValueError("Unexpected Staff source entry")
        data=path.read_bytes()
        if sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()!=digest:
            raise ValueError("Staff source blob differs")
        expected.add(name)
    actual={str(p.relative_to(staff)) for p in (staff/"src").rglob("*") if not p.is_dir() or p.is_symlink()}
    if not expected or actual!=expected:raise ValueError("Staff source inventory differs")
    # Match the existing exact owning API contract; do not alter its pin.
    raw=(staff/"src/staff_system/integration/event-reference-v1.json").read_bytes()
    pin=json.loads((ROOT/"src/reg_system/integration/staff-provider-pin.json").read_bytes())
    if raw!=(ROOT/"src/reg_system/integration/event-reference-v1.json").read_bytes() or sha256(raw).hexdigest()!=pin["contract_sha256"]:
        raise ValueError("Staff contract pin mismatch")
    if suite=="catalog":
        from catalog import run_suite
    elif suite=="orders":
        from orders import run_suite
    else:raise ValueError("Unknown fixture suite")
    return run_suite(candidate,staff/"src")

if __name__=="__main__":
    if len(sys.argv)!=4:raise SystemExit("Usage: witness EXACT_STAFF_SOURCE SIGNED_FOUNDATION catalog|orders")
    raise SystemExit(main(Path(sys.argv[1]).resolve(strict=True),Path(sys.argv[2]).resolve(strict=True),sys.argv[3]))
