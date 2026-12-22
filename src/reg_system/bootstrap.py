"""Verify separately built Foundation candidate before importing any upstream code."""
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path
import sys
import tempfile

from .consume_pin import parse_pin, verify_pin


@contextmanager
def verified_foundation(candidate: Path):
    if any(name == "lfc_foundation" or name.startswith("lfc_foundation.") for name in sys.modules):
        raise ValueError("Foundation already imported before verification.")
    raw = files("reg_system").joinpath("foundation-pin.json").read_bytes()
    pin = parse_pin(raw, "LFC-Reg-System")
    artifacts = verify_pin(candidate.absolute(), pin)
    with tempfile.TemporaryDirectory(prefix="lfc-reg-foundation-") as directory:
        package = Path(directory) / pin["artifacts"][0]["name"]
        package.write_bytes(artifacts[package.name])
        sys.path.insert(0, str(package))
        try:
            from lfc_foundation.version import VERSION
            if VERSION != pin["version"]:
                raise ValueError("Foundation version mismatch.")
            yield pin
        finally:
            sys.path.remove(str(package))
