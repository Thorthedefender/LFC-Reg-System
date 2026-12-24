"""Optional private loopback recovery extension of the TEST credential server."""
from pathlib import Path
from importlib.resources import files
import json
from time import time
from lfc_foundation.data import LocalStore,StoreConfig,DataError
from ..domain import DomainError
from .local_recovery import LocalAttendeeRecovery
from .local_server import _secret

PREFIX="/local-attendee-recovery/v1/"
FIELDS={"issue":{"client","current_password"},"recover":{"handle","client","recovery_code","new_password"}}
UNAUTHENTICATED={"recover"}


class LocalRecoveryProvider:
    def __init__(self,root:Path,*,profile,clock=time):
        if profile!="test" or not isinstance(root,Path) or not root.is_absolute():
            raise DomainError("REG_TEST_STORE_REQUIRED")
        contract=json.loads(files("reg_system.identity").joinpath("local-recovery-v1.json").read_text())
        if contract!={"version":"1.0.0","provider":"LFC-Reg-System","profile":"test","path":PREFIX+"{command}",
                "transport":"explicit optional private verified loopback HTTPS only",
                "issuer":"https://reg-local-account.synthetic.invalid","clients":["website-attendee","android-attendee"],
                "code_seconds":604800,"code_bits":256,"one_active_code_per_account":True,
                "digest_domain":"LFC-REG-LOCAL-TEST-RECOVERY-V1",
                "commands":{name:{"authentication":("exact-client-bearer-and-current-password" if name=="issue" else "exact-client-one-use-recovery-code"),
                                 "fields":sorted(FIELDS[name]),"success":200} for name in FIELDS},
                "revoke_all_account_sessions_on_recovery":True,"production_authorized":False}:
            raise DomainError("REG_TEST_STORE_REQUIRED")
        self.root,self.clock=root,clock

    def invoke(self,command,body,token):
        if command not in FIELDS or type(body) is not dict or set(body)!=FIELDS[command]:
            return 400,{"code":"INVALID_REQUEST"}
        if (command in UNAUTHENTICATED)!=(token is None):return 403,{"code":"DENIED"}
        try:
            if not (self.root/"reg.sqlite3").is_file():return 503,{"code":"UNAVAILABLE"}
            with LocalStore(StoreConfig(self.root,"LFC-Reg-System","test")) as store:
                recovery=LocalAttendeeRecovery(store,clock=self.clock)
                if command=="issue":
                    value=recovery.issue(token,body["client"],_secret(body["current_password"]))
                    return 200,{"recovery_code":value.code.reveal_text(),"client":value.client,"expires_at_epoch":value.expires_at}
                recovery.recover(body["handle"],body["client"],_secret(body["recovery_code"]),_secret(body["new_password"]))
                return 200,{"state":"password-recovered","login_required":True}
        except DomainError as exc:
            return (403,{"code":"DENIED"}) if str(exc)=="LOCAL_CREDENTIAL_DENIED" else (503,{"code":"UNAVAILABLE"})
        except (DataError,ValueError,TypeError,RuntimeError,OSError):return 503,{"code":"UNAVAILABLE"}
