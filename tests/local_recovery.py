"""Copy-only schema14 and account-owned one-use recovery tests through real TLS."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPSConnection
import json,ssl,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))


def run(candidate,artifact=None):
    if artifact is not None:sys.path.insert(0,str(artifact))
    from reg_system.bootstrap import verified_foundation
    if artifact is not None:
        import reg_system
        assert str(reg_system.__file__).startswith(str(artifact)+"/")
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-reg-recovery-") as td,ExitStack() as cleanup:
        from lfc_foundation.data import LocalStore,StoreConfig,MigrationRunner
        from lfc_foundation.diagnostic import SqliteAudit
        from lfc_foundation.security import SecretValue,TlsServerPolicy
        from lfc_foundation.values import encode_canonical
        from reg_system.domain import migrate,verify_schema
        from reg_system.domain.migrations import MIGRATIONS
        from reg_system.identity.local_credentials import LocalAttendeeCredentials
        from reg_system.identity.local_recovery import LocalAttendeeRecovery,RECOVERY_SECONDS
        from reg_system.identity.local_server import LocalCredentialProvider,LocalCredentialServer
        from reg_system.identity.local_recovery_server import LocalRecoveryProvider
        from reg_system.identity.local_password import fresh,SCHEME
        from lfc_foundation.values import new_id
        root=Path(td);old_store=root/"old";new_store=root/"current"
        now=[1000];clock=lambda:now[0]
        handle="test-recovery";password="Synthetic recovered account original 43!"
        replacement="Synthetic recovered account next 44!"
        third="Synthetic recovered account third 45!"
        secret=lambda x:SecretValue(x.encode())
        web,phone="website-attendee","android-attendee"
        # Prepare exact historical schema13, preserve rows during additive
        # copy-only migration; old source itself must never be modified.
        config=StoreConfig(old_store,"LFC-Reg-System","test")
        with LocalStore(config) as store:
            MigrationRunner(store).apply(MIGRATIONS[:-1])
            SqliteAudit(store.connection,"LFC-Reg-System").create_schema()
            actor,subject=new_id(),new_id();salt,verifier=fresh(password.encode())
            with store.transaction() as db:
                db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",(actor,"https://reg-local-account.synthetic.invalid",subject,"active",0,now[0]))
                db.execute("INSERT INTO attendee_local_credentials VALUES(?,?,?,?,?,?,?)",(actor,handle,SCHEME,salt,verifier,0,0))
            assert not verify_schema(store)
        original=(old_store/"reg.sqlite3").read_bytes()
        import shutil
        shutil.copytree(old_store,new_store)
        c=StoreConfig(new_store,"LFC-Reg-System","test")
        with LocalStore(c) as store:
            assert migrate(store)["applied"]==[14]
            assert verify_schema(store)
            assert store.connection.execute("SELECT actor_id,handle,salt,verifier FROM attendee_local_credentials").fetchone()==(actor,handle,salt,verifier)
            assert store.connection.execute("SELECT count(*) FROM attendee_local_recovery_codes").fetchone()==(0,)
        assert (old_store/"reg.sqlite3").read_bytes()==original
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),
                        "-days","1","-subj","/CN=lfc recovery fixture","-addext","subjectAltName=IP:127.0.0.1",
                        "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);tls=TlsServerPolicy(cert,key);context=ssl.create_default_context(cafile=str(cert))
        def start(server):
            cleanup.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            cleanup.callback(lambda:(server.shutdown(),thread.join(3)));return server.server_port
        provider=LocalCredentialProvider(new_store,profile="test",clock=clock)
        ext=LocalRecoveryProvider(new_store,profile="test",clock=clock)
        default=start(LocalCredentialServer(provider,tls,profile="test"))
        port=start(LocalCredentialServer(provider,tls,profile="test",recovery=ext))
        def request(path,body,token=None,*,p=port,headers=None):
            h={"Content-Type":"application/json",**(headers or {})}
            if token:h["Authorization"]="Bearer "+token
            conn=HTTPSConnection("127.0.0.1",p,context=context,timeout=10)
            try:
                conn.request("POST",path,encode_canonical(body),headers=h);r=conn.getresponse()
                assert r.getheader("Cache-Control")=="no-store"
                return r.status,json.loads(r.read())
            finally:conn.close()
        def call(cmd,body,token=None,**kw):return request("/local-attendee/v1/"+cmd,body,token,**kw)
        def recovery(cmd,body,token=None,**kw):return request("/local-attendee-recovery/v1/"+cmd,body,token,**kw)
        def login(client,pw=password):
            code,obj=call("login",{"handle":handle,"password":pw,"client":client})
            assert code==200;return obj["access_token"]
        w,p=login(web),login(phone)
        b={"client":web,"current_password":password}
        assert recovery("issue",b,w,p=default)[0]==404
        assert recovery("issue",b)[0]==403
        assert recovery("issue",b,p)[0]==403
        assert recovery("issue",b,w,headers={"Origin":"https://wrong.invalid"})[0]==403
        assert recovery("issue",{**b,"current_password":"Incorrect synthetic passphrase 61!"},w)[0]==403
        status,value=recovery("issue",b,w);assert status==200 and value["expires_at_epoch"]==now[0]+RECOVERY_SECONDS
        old_code=value["recovery_code"]
        status,value=recovery("issue",{"client":phone,"current_password":password},p);assert status==200
        code=value["recovery_code"];assert code!=old_code
        payload={"handle":handle,"client":phone,"recovery_code":code,"new_password":replacement}
        assert recovery("recover",{**payload,"client":web})[0]==403
        assert recovery("recover",{**payload,"client":"windows-staff"})[0]==403
        assert recovery("recover",{**payload,"handle":"test-other"})[0]==403
        assert recovery("recover",{**payload,"recovery_code":old_code})[0]==403
        assert recovery("recover",payload,p)[0]==403
        assert recovery("recover",{**payload,"new_password":password})[0]==403
        # The successful owning operation revokes both audiences and all existing provider sessions.
        from reg_system.identity import AttendeeAuthority
        with LocalStore(c) as store:
            local=LocalAttendeeCredentials(store,clock=clock)
            sessions=[]
            for client,token in ((web,w),(phone,p)):
                authority=AttendeeAuthority(store,local.trust(client),local.introspector(client),clock=clock)
                sessions.append(authority.open_session(token,client))
        assert recovery("recover",payload)==(200,{"state":"password-recovered","login_required":True})
        assert recovery("recover",payload)[0]==403
        assert call("account",{"client":web},w)[0]==403 and call("account",{"client":phone},p)[0]==403
        with LocalStore(c) as store:
            assert store.connection.execute("SELECT count(*) FROM attendee_sessions WHERE actor_id=? AND revoked=0",(actor,)).fetchone()==(0,)
            # Recovery event and password verifier only; no raw code in DB bytes.
            assert store.connection.execute("SELECT kind FROM attendee_local_recovery_events ORDER BY rowid").fetchall()==[("issued",),("issued",),("recovered",)]
            assert code.encode() not in (new_store/"reg.sqlite3").read_bytes()
        now[0]+=61
        token=login(phone,replacement)
        _,v=recovery("issue",{"client":phone,"current_password":replacement},token);code2=v["recovery_code"]
        assert call("change-password",{"client":phone,"current_password":replacement,"new_password":third},token)[0]==200
        assert recovery("recover",{**payload,"recovery_code":code2})[0]==403
        now[0]+=61;token=login(phone,third)
        _,v=recovery("issue",{"client":phone,"current_password":third},token);expired=v["recovery_code"]
        now[0]+=RECOVERY_SECONDS
        assert recovery("recover",{**payload,"recovery_code":expired})[0]==403
        token=login(phone,third)
        _,v=recovery("issue",{"client":phone,"current_password":third},token);race=v["recovery_code"]
        # Two independent LocalStore connections race for the same code.
        def compete():
            from reg_system.domain import DomainError
            with LocalStore(c) as store:
                try:LocalAttendeeRecovery(store,clock=clock).recover(handle,phone,secret(race),secret(replacement));return True
                except DomainError:return False
        with ThreadPoolExecutor(max_workers=2) as pool:assert sorted(pool.map(lambda _:compete(),range(2)))==[False,True]
        now[0]+=61
        for _ in range(20):assert recovery("recover",{**payload,"recovery_code":race})[0]==403
        assert call("login",{"handle":handle,"client":phone,"password":replacement})[0]==403
        now[0]+=61;assert login(phone,replacement)
        assert (old_store/"reg.sqlite3").read_bytes()==original
        print("PASS: schema13 copy-only recovery schema14; exact opted-in TLS, default denial, current password, separate audience, replaced/expired/replayed codes, atomic revocation and race, no plaintext, source unchanged.")


if __name__=="__main__":run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None)
