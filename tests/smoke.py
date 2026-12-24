"""Exercise independent source/packaged Registration runtime and actual loopback HTTP."""
from pathlib import Path
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import urllib.error


def check(command, candidate, env, cwd):
    args = [*command, "--foundation-candidate", str(candidate), "--config", str(cwd / "config.json")]
    doctor = subprocess.run(args + ["doctor"], env=env, cwd=cwd, check=True, capture_output=True, text=True)
    info = json.loads(doctor.stdout)
    assert info["ready"] is True and info["service"] == "LFC-Reg-System"
    assert info["foundation_version"] == "0.1.0-dev.65" and info["network_scope"] == "loopback-only"
    with subprocess.Popen(args + ["serve"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=cwd) as proc:
        try:
            if not select.select([proc.stdout], [], [], 5)[0]:
                raise AssertionError("Registration did not start.")
            address = json.loads(proc.stdout.readline())
            assert address["host"] == "127.0.0.1"
            base = f"http://127.0.0.1:{address['port']}"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for path in ("/healthz", "/readyz"):
                with opener.open(base + path, timeout=3) as response:
                    assert response.status == 200 and json.load(response) == info
            for request, status in ((base + "/missing", 404),
                (urllib.request.Request(base + "/healthz", headers={"Authorization": "Synthetic-test-only"}), 400),
                (urllib.request.Request(base + "/healthz", method="POST"), 405)):
                try:
                    opener.open(request, timeout=3)
                except urllib.error.HTTPError as error:
                    assert error.code == status
                else:
                    raise AssertionError("Unexpected operation allowed.")
        finally:
            proc.terminate(); proc.wait(timeout=5)
        assert proc.returncode == 0


def main():
    if not __debug__:
        raise RuntimeError("Run smoke checks without optimization.")
    root = Path(__file__).resolve().parents[1]
    candidate = Path(sys.argv[1]).absolute()
    with tempfile.TemporaryDirectory(prefix="lfc-reg-check-") as temp:
        work = Path(temp)
        (work / "config.json").write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        env = os.environ.copy(); env["PYTHONPATH"] = str(root / "src"); env["PYTHONDONTWRITEBYTECODE"] = "1"
        check([sys.executable, "-m", "reg_system"], candidate, env, work)
        subprocess.run([sys.executable, "-c", """
from pathlib import Path
import sys
from reg_system.bootstrap import verified_foundation
with verified_foundation(Path(sys.argv[1])):
    from lfc_foundation.config import Config
    from reg_system.runtime import RegRuntime
    runtime = RegRuntime(Config(profile="test"))
    assert runtime.start()["ready"]
    runtime.component.contract = None
    assert runtime.report(True)[0] == 503 and not runtime.report(True)[1]["ready"]
    runtime.stop()
""", str(candidate)], check=True, env=env, cwd=work)
        for label in ("first", "second"):
            subprocess.run([sys.executable, str(root / "scripts/build.py"), "--output-dir", str(work / label)], check=True, cwd=work)
        left = next((work / "first").glob("*.pyz")); right = next((work / "second").glob("*.pyz"))
        assert left.read_bytes() == right.read_bytes()
        env.pop("PYTHONPATH", None)
        check([sys.executable, str(left)], candidate, env, work)
        command = [sys.executable, str(left), "--foundation-candidate", str(candidate),
                   "--config", str(work / "config.json"), "--store-root", str(work / "domain")]
        missing = subprocess.run(command + ["doctor"], cwd=work, env=env, capture_output=True)
        assert missing.returncode == 2
        migrated = subprocess.run(command + ["migrate"], cwd=work, env=env, capture_output=True, check=True)
        assert json.loads(migrated.stdout)["applied"] == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
        ready = subprocess.run(command + ["doctor"], cwd=work, env=env, capture_output=True, check=True)
        assert json.loads(ready.stdout)["ready"] is True
        repeated = subprocess.run(command + ["migrate"], cwd=work, env=env, capture_output=True, check=True)
        assert json.loads(repeated.stdout)["applied"] == []
        wrong = work / "bad-candidate"; shutil.copytree(candidate, wrong)
        next(wrong.glob("*.pyz")).write_bytes(b"synthetic corruption")
        denied = subprocess.run([sys.executable, str(left), "--foundation-candidate", str(wrong), "doctor"],
                                cwd=work, env=env, capture_output=True)
        assert denied.returncode == 2
        (work / "config.json").write_text('{"schema_version":1,"profile":"production","log_level":"INFO"}')
        denied = subprocess.run([sys.executable, str(left), "--foundation-candidate", str(candidate),
                                 "--config", str(work / "config.json"), "doctor"], cwd=work, env=env, capture_output=True)
        assert denied.returncode == 2
        print("Source and packaged Registration health/readiness, denied routes/credentials, config/pin failures and reproducible build passed.")


if __name__ == "__main__":
    main()
