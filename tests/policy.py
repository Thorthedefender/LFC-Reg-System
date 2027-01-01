"""Actual TLS Registration policy endpoint, idempotent immutable mutations and scoped staff proof."""
from pathlib import Path
import sys
import tempfile
import subprocess
from threading import Thread
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from reg_system.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority
        from lfc_foundation.permissions import Grant
        from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.communication import HttpTransport,ApiClient,RetryPolicy,CommunicationError
        from lfc_foundation.values import new_id
        from reg_system.domain import migrate
        from reg_system.catalog import CatalogStaffDirectory
        from reg_system.catalog.provider import CatalogPolicyProvider
        from reg_system.catalog.server import PolicyServer

        class PolicyTests(unittest.TestCase):
            def test_real_tls_catalog_policy_and_idempotency(self):
                with tempfile.TemporaryDirectory() as temp:
                    root=Path(temp);reg_root=root/"reg"
                    org,event,other,subject,actor,pool,tier,discount=[new_id() for _ in range(8)]
                    with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as store:
                        migrate(store)
                        # Synthetic reference fixture; Reg 002/004 actual provider tests independently cover refresh/auth.
                        with store.transaction() as db:
                            for e in (event,other):
                                db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(e,org,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z","published",1,"1.0.0","2026-12-22T07:00:00.000Z"))
                    now=1000
                    trust=TrustPolicy("https://staff.synthetic.invalid","lfc-reg-api","staff",staff_acr="urn:lfc:test:mfa")
                    issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:now)
                    token=issuer.issue(subject,"reg.catalog.manage").access
                    provider=CatalogPolicyProvider(reg_root,trust,issuer,CatalogStaffDirectory(trust.issuer,subject,actor),
                            (Grant(actor,"staff",org,event,"reg.catalog.manage","allow",now+100),),profile="test",clock=lambda:now)
                    cert,key=root/"cert.pem",root/"key.pem"
                    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=synthetic-reg-policy","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                    with PolicyServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
                        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                        try:
                            origin=f"https://127.0.0.1:{server.server_port}"
                            client=ApiClient(HttpTransport(origin,tls_policy=TlsClientPolicy(ca_file=cert)),retry=RetryPolicy(attempts=2))
                            def put(kind,rid,body,event_id=event,access=token,key_id=None):
                                return client.request("PUT",f"/internal/v1/orgs/{org}/events/{event_id}/{kind}/{rid}",payload=body,authorization="Bearer "+access,idempotency_key=key_id or rid,provider_idempotent=True,timeout=3).value
                            body={"name":"Synthetic pool","capacity":2}
                            self.assertEqual(put("pools",pool,body)["status"],"created")
                            self.assertEqual(put("pools",pool,body)["status"],"created")
                            with self.assertRaises(CommunicationError) as conflict:put("pools",pool,{"name":"Synthetic pool","capacity":3})
                            self.assertEqual(conflict.exception.status,409)
                            with self.assertRaises(CommunicationError) as denied:put("pools",new_id(),body,event_id=other)
                            self.assertEqual(denied.exception.status,403)
                            with self.assertRaises(CommunicationError):put("pools",new_id(),body,access="synthetic-invalid")
                            with self.assertRaises(CommunicationError) as malformed:put("pools",new_id(),body,key_id=new_id())
                            self.assertEqual(malformed.exception.status,400)
                            sale={"sale_starts":"2027-01-01T00:00:00.000Z","sale_ends":"2027-01-02T00:00:00.000Z"}
                            tier_body={"pool_id":pool,"name":"Synthetic tier","price_minor":1000,"eligibility":"verified-attendee",**sale}
                            self.assertEqual(put("tiers",tier,tier_body)["status"],"created")
                            coupon={"tier_id":tier,"code":"SAVE10","kind":"basis-points","value":1000,"max_uses":1,**sale}
                            self.assertEqual(put("discounts",discount,coupon)["status"],"created")
                            self.assertEqual(put("discounts",discount,coupon)["status"],"created")
                            with self.subTest("duplicate code is a business conflict"):
                                with self.assertRaises(CommunicationError) as duplicate:
                                    put("discounts",new_id(),coupon)
                                self.assertEqual(duplicate.exception.status,409)
                            with self.assertRaises(CommunicationError) as changed:
                                put("discounts",discount,{**coupon,"value":2000})
                            self.assertEqual(changed.exception.status,409)
                            with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as store:
                                with store.transaction() as db:
                                    db.execute("UPDATE event_refs SET state='closed',revision=2 WHERE org_id=? AND event_id=?",(org,event))
                            # An unchanged committed pool/tier receipt survives closure;
                            # no new catalog records or revised quantities are allowed.
                            for kind,rid,value,change in (
                                ("pools",pool,body,{"capacity":3}),
                                ("tiers",tier,tier_body,{"price_minor":2000}),
                            ):
                                with self.subTest("exact closed retry",kind=kind):
                                    self.assertEqual(put(kind,rid,value),{"status":"created","resource_id":rid})
                                for attempt_id,attempt_body in ((new_id(),value),(rid,{**value,**change})):
                                    with self.assertRaises(CommunicationError) as held:
                                        put(kind,attempt_id,attempt_body)
                                    self.assertEqual(held.exception.status,409)
                                with self.assertRaises(CommunicationError) as denied:
                                    put(kind,rid,value,event_id=other)
                                self.assertEqual(denied.exception.status,403)
                            # A lost response is recoverable, but closure holds all new discounts.
                            self.assertEqual(put("discounts",discount,coupon)["status"],"created")
                            with self.subTest("closed reference refuses a new coupon"):
                                with self.assertRaises(CommunicationError) as closed:
                                    put("discounts",new_id(),{**coupon,"code":"NEWCODE"})
                                self.assertEqual(closed.exception.status,409)
                            with self.assertRaises(CommunicationError) as changed_closed:
                                put("discounts",discount,{**coupon,"value":2000})
                            self.assertEqual(changed_closed.exception.status,409)
                        finally:server.shutdown();thread.join(3)
                    with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as store:
                        self.assertEqual(store.connection.execute("SELECT id,capacity FROM ticket_pools").fetchall(),[(pool,2)])
                        self.assertEqual(store.connection.execute("SELECT id,pool_id,price_minor FROM ticket_tiers").fetchall(),[(tier,pool,1000)])
                        self.assertEqual(store.connection.execute("SELECT id,code,value,max_uses FROM ticket_discounts").fetchall(),[(discount,"SAVE10",1000,1)])
                        self.assertEqual(store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],3)
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PolicyTests))
        return 0 if result.wasSuccessful() else 1

if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
