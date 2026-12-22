"""Actual Reg account/session persistence and trusted synthetic issuer verification."""
from pathlib import Path
import sys
import tempfile
import unittest
import json
import subprocess
from threading import Thread
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import parse_qs
from hashlib import sha256

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from reg_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority,IdentityError,HttpsIntrospectionClient
        from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.values import new_id
        from reg_system.domain import EventScope,DomainError,migrate
        from reg_system.identity import AttendeeAuthority

        class IdentityTests(unittest.TestCase):
            def setUp(self):
                self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
                self.store=LocalStore(StoreConfig(Path(self.temp.name),"LFC-Reg-System","test"))
                self.addCleanup(self.store.close);migrate(self.store)
                self.now=1000
                self.trust=TrustPolicy("https://attendee.synthetic.invalid","lfc-reg-api","attendee")
                self.issuer=SyntheticAuthority(Config(profile="test"),self.trust,clock=lambda:self.now)
                self.verification=True;self.recovery_challenge=None
                parent=self
                class Introspector:
                    def inspect(self,token):
                        claims=parent.issuer.inspect(token)
                        claims["lfc_account_verified"]=parent.verification
                        if parent.recovery_challenge is not None:
                            claims["lfc_recovery_verified"]=True
                            claims["lfc_recovery_challenge"]=parent.recovery_challenge
                        return claims
                self.introspector=Introspector()
                self.auth=AttendeeAuthority(self.store,self.trust,self.introspector,clock=lambda:self.now)
                self.subject,self.other_subject=new_id(),new_id()
                self.access=self.issuer.issue(self.subject,"reg.attendee.read-self").access
                self.other_access=self.issuer.issue(self.other_subject,"reg.attendee.read-self").access
                self.scope=EventScope(new_id(),new_id());self.other_scope=EventScope(self.scope.org_id,new_id())
                # Synthetic isolated Reg references for identity unit tests; Reg 002 actual cross-repo test separately.
                with self.store.transaction() as db:
                    for scope in (self.scope,self.other_scope):
                        db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(scope.event_id,scope.org_id,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z","published",1,"1.0.0","2026-12-22T07:00:00.000Z"))

            def signup(self):
                actor=self.auth.onboard(self.access)
                self.assertEqual(self.auth.onboard(self.access),actor)
                return self.auth.open_session(self.access,"website-attendee")

            def test_verification_and_profile_scope_cross_client(self):
                self.verification=False
                with self.assertRaises(DomainError):self.auth.onboard(self.access)
                self.verification=True;session=self.signup()
                self.auth.onboard(self.other_access)
                other=self.auth.open_session(self.other_access,"website-attendee")
                attendee=new_id()
                self.assertEqual(self.auth.create_profile(session.secret,self.access,session.client,self.scope,attendee,"Synthetic","2027-02-01T00:00:00.000Z","2026-12-22T07:00:00.000Z"),"created")
                self.assertEqual(self.auth.read_profile(session.secret,self.access,session.client,self.scope,attendee)["id"],attendee)
                self.assertIsNone(self.auth.read_profile(other.secret,self.other_access,other.client,self.scope,attendee))
                self.assertIsNone(self.auth.read_profile(session.secret,self.access,session.client,self.other_scope,attendee))
                with self.assertRaises(DomainError):self.auth.read_profile(session.secret,self.access,"reference-test",self.scope,attendee)
                with self.assertRaises(DomainError):self.auth.read_profile(session.secret,self.other_access,session.client,self.scope,attendee)

            def test_session_cap_revoke_and_expiry(self):
                first=self.signup()
                for _ in range(7):self.assertIsNotNone(self.auth.open_session(self.access,"website-attendee"))
                self.assertIsNone(self.auth.open_session(self.access,"website-attendee"))
                self.assertNotIn(first.secret,repr(first))
                self.assertNotIn(first.secret,str(self.store.connection.execute("SELECT * FROM attendee_sessions").fetchall()))
                self.auth.close_session(first.secret,self.access,first.client)
                with self.assertRaises(DomainError):self.auth.session_principal(first.secret,self.access,first.client)
                another=self.auth.open_session(self.access,"website-attendee")
                self.now+=301
                with self.assertRaises(DomainError):self.auth.session_principal(another.secret,self.access,another.client)

            def test_recovery_bound_proof_generation_and_replay(self):
                session=self.signup();state=self.auth.begin_recovery(self.access)
                with self.assertRaises(DomainError):self.auth.complete_recovery(state,self.access)
                self.now+=1
                new_token=self.issuer.issue(self.subject,"reg.attendee.read-self").access
                self.recovery_challenge=sha256(state.encode()).hexdigest()
                self.assertEqual(self.auth.complete_recovery(state,new_token),"recovered")
                self.assertEqual(self.auth.complete_recovery(state,new_token),"denied")
                with self.assertRaises(DomainError):self.auth.open_session(self.access,"website-attendee")
                with self.assertRaises(DomainError):self.auth.session_principal(session.secret,new_token,session.client)
                self.assertIsNotNone(self.auth.open_session(new_token,"website-attendee"))

            def test_actual_verified_tls_account_proof(self):
                root=Path(self.temp.name);cert=root/"ca.pem";key=root/"key.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-attendee","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                backend=self.introspector;credential="synthetic-test-service"
                class Handler(BaseHTTPRequestHandler):
                    def log_message(self,*args):pass
                    def do_POST(self):
                        form=parse_qs(self.rfile.read(int(self.headers.get("Content-Length","0"))).decode("ascii"))
                        valid=self.headers.get("Authorization")=="Bearer "+credential and self.path=="/introspect"
                        value=backend.inspect(form["token"][0]) if valid and form.get("token") else {"active":False}
                        raw=json.dumps(value).encode()
                        self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
                with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
                    server.socket=TlsServerPolicy(cert,key).context().wrap_socket(server.socket,server_side=True)
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        url=f"https://127.0.0.1:{server.server_port}/introspect"
                        rejected=AttendeeAuthority(self.store,self.trust,HttpsIntrospectionClient(url,lambda:credential,timeout=3),clock=lambda:self.now)
                        with self.assertRaises(DomainError):rejected.onboard(self.access)
                        accepted=AttendeeAuthority(self.store,self.trust,HttpsIntrospectionClient(url,lambda:credential,timeout=3,tls_policy=TlsClientPolicy(ca_file=cert)),clock=lambda:self.now)
                        actor=accepted.onboard(self.access)
                        self.assertEqual(accepted.authenticate(self.access).actor_id,actor)
                    finally:
                        server.shutdown();thread.join(3)

            def test_login_handoff_and_wrong_issuer(self):
                flow=self.auth.flow("https://website.synthetic.invalid/callback",clock=lambda:self.now)
                start=flow.begin()
                proof=flow.consume(start.state,self.trust.issuer,start.redirect_uri)
                self.assertTrue(proof.verifier)
                with self.assertRaises(IdentityError):flow.consume(start.state,self.trust.issuer,start.redirect_uri)
                parent=self
                class Wrong:
                    def inspect(self,token):
                        claims=parent.introspector.inspect(token);claims["iss"]="https://staff.synthetic.invalid";return claims
                wrong=AttendeeAuthority(self.store,self.trust,Wrong(),clock=lambda:self.now)
                with self.assertRaises(DomainError):wrong.onboard(self.access)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(IdentityTests))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
