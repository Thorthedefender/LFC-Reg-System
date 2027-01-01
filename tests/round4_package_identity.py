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
EXPECTED = "0.1.0-dev.36"

class PackageIdentity(unittest.TestCase):
    def test_source_and_exact_provider_identity(self):
        from reg_system import VERSION
        self.assertEqual(VERSION, EXPECTED)
        contract = json.loads((ROOT / "src/reg_system/summary/owner-summary-v1.json").read_text())
        schema = contract["components"]["schemas"]["OwnerSummary"]
        self.assertEqual(schema["properties"]["provider_version"]["enum"], [EXPECTED])
        self.assertEqual(schema["properties"]["contract_version"]["enum"], ["1.0.0"])

    def test_reviewed_staff_provider_metadata(self):
        pin = json.loads((ROOT / "src/reg_system/integration/staff-provider-pin.json").read_text())
        self.assertEqual(pin, {
            "schema_version": 1,
            "provider": "LFC-Staff-System",
            "artifact_version": "0.1.0-dev.40",
            "source_commit": "78bd4cd7820ab8ec36efa3c9c0e7a52dad7df8a3",
            "artifact_sha256": "0e4cfb314d310ad5e6e52b0e04557eda8ccbe1b15f429c9d4304c8c968d3f46d",
            "api_version": "1.0.0",
            "contract_sha256": "2cf91d6fa03ead49eaa30ed234845598bf24d5d9744be09709fedb24f493d8fd",
            "capability": "staff.event.reference",
            "scope": "local-test-integration",
        })
        contract = (ROOT / "src/reg_system/integration/event-reference-v1.json").read_bytes()
        self.assertEqual(sha256(contract).hexdigest(), pin["contract_sha256"])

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
