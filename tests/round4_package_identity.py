"""Round 4 unsigned Registration package identity and deterministic build evidence."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from hashlib import sha256
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = "0.1.0-dev.34"

class PackageIdentity(unittest.TestCase):
    def test_source_and_exact_provider_identity(self):
        from reg_system import VERSION
        self.assertEqual(VERSION, EXPECTED)
        contract = json.loads((ROOT / "src/reg_system/summary/owner-summary-v1.json").read_text())
        schema = contract["components"]["schemas"]["OwnerSummary"]
        self.assertEqual(schema["properties"]["provider_version"]["enum"], [EXPECTED])
        self.assertEqual(schema["properties"]["contract_version"]["enum"], ["1.0.0"])

    def test_two_unsigned_builds_and_archive_members(self):
        with tempfile.TemporaryDirectory() as temp:
            outputs = []
            for name in ("first", "second"):
                output = Path(temp) / name
                subprocess.run([sys.executable, str(ROOT / "scripts/build.py"), "--output-dir", str(output)], check=True, capture_output=True)
                artifact = output / f"lfc-reg-system-{EXPECTED}.pyz"
                raw = artifact.read_bytes()
                self.assertEqual(artifact.with_suffix(".pyz.sha256").read_text(), f"{sha256(raw).hexdigest()}  {artifact.name}\n")
                with ZipFile(artifact) as archive:
                    self.assertIsNone(archive.testzip())
                    expected = {"__main__.py"} | {p.relative_to(ROOT / "src").as_posix() for p in (ROOT / "src/reg_system").rglob("*") if p.suffix in (".py", ".json")}
                    self.assertEqual(set(archive.namelist()), expected)
                    self.assertEqual(len(archive.namelist()), len(expected))
                    for member in expected - {"__main__.py"}:
                        self.assertEqual(archive.read(member), (ROOT / "src" / member).read_bytes())
                    self.assertIn(f'VERSION = "{EXPECTED}"'.encode(), archive.read("reg_system/__init__.py"))
                outputs.append(raw)
            self.assertEqual(*outputs)

if __name__ == "__main__":
    unittest.main()
