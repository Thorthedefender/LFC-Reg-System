"""Deterministic independent Registration zipapp without bundling upstream or interpreter."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from runpy import run_path
from zipfile import ZipFile, ZipInfo, ZIP_STORED

ROOT = Path(__file__).resolve().parents[1]
VERSION = run_path(str(ROOT / "src/reg_system/__init__.py"))["VERSION"]


def entry(archive, name, data):
    info = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    info.compress_type = ZIP_STORED
    archive.writestr(info, data)


def build(output):
    output.mkdir(parents=True, exist_ok=True)
    target = output / f"lfc-reg-system-{VERSION}.pyz"
    with ZipFile(target, "x") as archive:
        entry(archive, "__main__.py", b"from reg_system.cli import main\nraise SystemExit(main())\n")
        for path in sorted((ROOT / "src/reg_system").rglob("*")):
            if path.suffix not in (".py", ".json"):
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError("Unsafe source member.")
            entry(archive, path.relative_to(ROOT / "src").as_posix(), path.read_bytes())
    digest = sha256(target.read_bytes()).hexdigest()
    target.with_suffix(".pyz.sha256").write_text(f"{digest}  {target.name}\n")
    return target, digest


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    target, digest = build(parser.parse_args().output_dir)
    print(digest, target)
