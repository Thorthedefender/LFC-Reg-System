"""LFC-Foundation framework component for Registration's initial diagnostic contract."""
from importlib.resources import files
import json

from lfc_foundation.contracts import compile_contract, validate_payload
from lfc_foundation.framework import Application, ComponentSpec
from lfc_foundation.version import VERSION as FOUNDATION_VERSION
from . import VERSION
from .domain.component import DomainComponent


class ContractComponent:
    def __init__(self):
        self.contract = None

    def start(self, context):
        context.checkpoint()
        self.contract = compile_contract(json.loads(files("reg_system").joinpath("health-contract.json").read_text()))
        if self.contract.provider != "LFC-Reg-System":
            raise ValueError("Unsupported provider.")

    def stop(self, context):
        self.contract = None

    def healthy(self, context):
        return self.contract is not None


class RegRuntime:
    def __init__(self, config, store_root=None):
        self.profile = config.profile
        self.component = ContractComponent()
        self.app = Application(config)
        self.app.add_component(ComponentSpec("reg-contract", self.component))
        if store_root is not None:
            self.app.add_component(ComponentSpec("reg-domain", DomainComponent(store_root, config.profile), ("reg-contract",)))

    def start(self):
        return self.app.start()

    def stop(self):
        return self.app.stop()

    def report(self, readiness=False):
        health = self.app.health()
        result = {"service": "LFC-Reg-System", "version": VERSION,
                  "foundation_version": FOUNDATION_VERSION, "ready": health["ready"],
                  "profile": self.profile, "network_scope": "loopback-only"}
        code = 503 if readiness and not result["ready"] else 200
        contract = self.component.contract
        if contract is not None:
            operation = contract.operation("getReadiness" if readiness else "getHealth")
            validate_payload(operation.responses[str(code)], result)
        return code, result
