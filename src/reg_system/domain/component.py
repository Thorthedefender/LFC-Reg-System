"""Explicit existing-store health; service startup never auto-migrates."""
from pathlib import Path
from lfc_foundation.data import LocalStore, StoreConfig
from .migrations import verify_schema
from .model import DomainError


class DomainComponent:
    def __init__(self, root: Path, profile: str):
        self.root, self.profile = root, profile
        self.store = None

    def start(self, context):
        if self.profile != "test" or not (self.root / "reg.sqlite3").is_file():
            raise DomainError("EXISTING_TEST_STORE_REQUIRED")
        self.store = LocalStore(StoreConfig(self.root, "LFC-Reg-System", "test"))
        if not verify_schema(self.store):
            raise DomainError("SCHEMA_NOT_READY")

    def stop(self, context):
        if self.store is not None:
            self.store.close()
            self.store = None

    def healthy(self, context):
        return self.store is not None and verify_schema(self.store)
