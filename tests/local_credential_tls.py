"""Actual isolated HTTPS local account flow into existing attendee provider."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from http.client import HTTPSConnection
from importlib.resources import files
import json,ssl,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(Path(sys.argv[2]).resolve() if len(sys.argv)>2 else ROOT/"src"))
from reg_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate),TemporaryDirectory() as td,ExitStack() as stack:
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from reg_system.domain import EventScope,migrate
        from reg_system.identity import AttendeeAuthority
        from reg_system.identity.local_credentials import LocalAttendeeCredentials,OwningStoreIntrospector
        from reg_system.identity.local_server import LocalCredentialProvider,LocalCredentialServer,FIELDS,UNAUTHENTICATED,MAX_BODY
        from reg_system.identity.local_credentials import ISSUER,AUDIENCES,SCOPES,ACCESS_SECONDS
        contract=json.loads(files("reg_system.identity").joinpath("local-credentials-v1.json").read_text())
        assert contract["issuer"]==ISSUER and contract["client_audiences"]==AUDIENCES and contract["scopes"]==SCOPES.split()
        assert contract["access_seconds"]==ACCESS_SECONDS and contract["body_max_bytes"]==MAX_BODY
        assert {k:set(v["fields"]) for k,v in contract["commands"].items()}==FIELDS
        assert {k for k,v in contract["commands"].items() if v["authentication"]=="none"}==UNAUTHENTICATED
        from reg_system.webapi import RegistrationProvider,RegistrationServer
        root=Path(td);store_root=root/"reg"
        config=StoreConfig(store_root,"LFC-Reg-System","test")
        with LocalStore(config) as store:migrate(store)
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-local-credentials","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);tls=TlsServerPolicy(cert,key);context=ssl.create_default_context(cafile=str(cert))
        now=1000;clock=lambda:now
        def start(server):
            stack.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def close():server.shutdown();thread.join(3)
            stack.callback(close)
            return server.server_port
        issuer_port=start(LocalCredentialServer(LocalCredentialProvider(store_root,profile="test",clock=clock),tls,profile="test"))
        with LocalStore(config) as store:
            local=LocalAttendeeCredentials(store,clock=clock)
            webtrust=local.trust("website-attendee");androidtrust=local.trust("android-attendee")
        web_port=start(RegistrationServer(RegistrationProvider(store_root,webtrust,OwningStoreIntrospector(store_root,"website-attendee",clock=clock),None,profile="test",clock=clock),tls,profile="test"))
        android_port=start(RegistrationServer(RegistrationProvider(store_root,androidtrust,OwningStoreIntrospector(store_root,"android-attendee",clock=clock),None,profile="test",clock=clock,client="android-attendee"),tls,profile="test"))
        def request(port,path,data=None,token=None,headers=None,raw=None,method="POST",trust=context):
            h={"Content-Type":"application/json",**(headers or {})}
            if token is not None:h["Authorization"]="Bearer "+token
            conn=HTTPSConnection("127.0.0.1",port,context=trust,timeout=8)
            try:
                conn.request(method,path,body=raw if raw is not None else encode_canonical(data or {}),headers=h)
                response=conn.getresponse();body=response.read()
                assert response.getheader("Cache-Control")=="no-store"
                return response.status,json.loads(body)
            finally:conn.close()
        def call(command,body=None,token=None,**options):return request(issuer_port,"/local-attendee/v1/"+command,body,token,**options)
        old="fixture attendee secure passphrase";new="different synthetic attendee passphrase"
        creation={"handle":"test-alice","password":old}
        assert call("create",creation,headers={"Origin":"https://wrong.invalid"})[0]==403
        assert call("create",creation,headers={"Host":"wrong.invalid"})[0]==403
        assert call("create",creation,headers={"Cookie":"bad"})[0]==403
        assert call("create",creation,headers={"Sec-Fetch-Site":"same-origin"})[0]==403
        assert call("create",raw=b'{"handle":"test-alice","handle":"test-other","password":"duplicate"}')[0]==400
        try:call("create",creation,trust=ssl.create_default_context());raise AssertionError("Untrusted TLS accepted")
        except ssl.SSLError:pass
        assert call("create",creation)==(201,{"state":"created"})
        assert call("create",creation)==(403,{"code":"DENIED"})
        assert call("account",{"client":"website-attendee"})[0]==403
        assert call("login",{**creation,"client":"windows-staff"})[0]==403
        assert call("login",{**creation,"client":"website-attendee","password":"wrong synthetic attendee passphrase"})[0]==403
        status,web=call("login",{**creation,"client":"website-attendee"});assert status==200
        status,phone=call("login",{**creation,"client":"android-attendee"});assert status==200
        w,p=web["access_token"],phone["access_token"]
        assert web["expires_at_epoch"]==phone["expires_at_epoch"]==now+1600
        _,wa=call("account",{"client":"website-attendee"},w);_,pa=call("account",{"client":"android-attendee"},p)
        assert wa["actor_id"]==pa["actor_id"]
        assert call("account",{"client":"android-attendee"},w)[0]==403
        assert call("account",{"client":"website-attendee"},p)[0]==403
        scope=EventScope(new_id(),new_id());other=EventScope(scope.org_id,new_id())
        attendee=new_id()
        with LocalStore(config) as store:
            with store.transaction() as db:
                for item in (scope,other):
                    db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(item.event_id,item.org_id,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z","published",1,"1.0.0","2026-12-23T07:00:00.000Z"))
            local=LocalAttendeeCredentials(store,clock=clock)
            auth=AttendeeAuthority(store,local.trust("website-attendee"),local.introspector("website-attendee"),clock=clock)
            proof=auth.open_session(w,"website-attendee")
            assert auth.create_profile(proof.secret,w,"website-attendee",scope,attendee,"Synthetic LFC attendee","2027-02-01T00:00:00.000Z","2026-12-23T07:00:00.000Z")=="created"
        def reg(port,client,command,data,token,event=scope):
            return request(port,f"/{client}/v1/orgs/{event.org_id}/events/{event.event_id}/registration/{command}",data,token)
        assert reg(web_port,"attendee","onboard",{},w)==(200,{"state":"verified"})
        status,ws=reg(web_port,"attendee","session-open",{},w);assert status==200
        status,ps=reg(android_port,"android-attendee","session-open",{},p);assert status==200
        assert reg(web_port,"attendee","session-open",{},p)[0]==403
        assert reg(android_port,"android-attendee","session-open",{},w)[0]==403
        for port,client,session,token in ((web_port,"attendee",ws,w),(android_port,"android-attendee",ps,p)):
            status,profile=reg(port,client,"profile-current",{"session":session["session"]},token)
            assert status==200 and profile["profile"]["attendee_id"]==attendee
            status,unrelated=reg(port,client,"profile-current",{"session":session["session"]},token,other)
            assert status==200 and unrelated["profile"] is None
        assert call("change-password",{"client":"website-attendee","current_password":old,"new_password":new},w)==(200,{"state":"password-changed","login_required":True})
        assert reg(web_port,"attendee","session-open",{},w)[0]==403
        assert reg(android_port,"android-attendee","session-open",{},p)[0]==403
        assert call("login",{**creation,"client":"website-attendee"})[0]==403
        status,login=call("login",{**creation,"password":new,"client":"website-attendee"});assert status==200
        token=login["access_token"];assert call("logout",{"client":"website-attendee"},token)==(200,{"state":"closed"})
        assert call("account",{"client":"website-attendee"},token)[0]==403
        database=(store_root/"reg.sqlite3").read_bytes()
        assert all(secret.encode() not in database for secret in (old,new,w,p,token))
        print("Actual private verified HTTPS signup/login both audiences, owning event/self account profile, malformed/foreign/role/cross-client denial, password change revokes all sessions, logout, no plaintext persisted passed.")
    return 0

if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).resolve()))
