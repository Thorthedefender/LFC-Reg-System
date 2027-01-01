"""Actual cross-repository Staff TLS reference and Reg owning profile/consent/restore tests."""
from pathlib import Path
import json
from hashlib import sha256
from zipfile import ZipFile
import os
import subprocess
import sys
import tempfile
from threading import Thread,Barrier
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from reg_system.bootstrap import verified_foundation


def run(candidate,staff_package):
    pin=json.loads((ROOT/"src/reg_system/integration/staff-provider-pin.json").read_text())
    raw=staff_package.read_bytes()
    if sha256(raw).hexdigest()!=pin["artifact_sha256"]:
        raise RuntimeError("Staff artifact pin mismatch.")
    with ZipFile(staff_package) as archive:
        contract=archive.read("staff_system/integration/event-reference-v1.json")
        if sha256(contract).hexdigest()!=pin["contract_sha256"] or contract!=(ROOT/"src/reg_system/integration/event-reference-v1.json").read_bytes():
            raise RuntimeError("Staff contract pin mismatch.")
    with tempfile.TemporaryDirectory(prefix="lfc-reg-crossrepo-") as artifact_root:
        staff=Path(artifact_root)/"staff.pyz";staff.write_bytes(raw)
        return run_suite(candidate,staff)


def run_suite(candidate,staff):
    """Fixture entry point, only after the caller verifies exact package or source."""
    with verified_foundation(candidate):
        sys.path.insert(0,str(staff))
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig,MigrationRunner,DataError
        from lfc_foundation.identity import SyntheticAuthority,TrustPolicy
        from lfc_foundation.permissions import Grant
        from reg_system.catalog import CatalogAdmin,CatalogStaffDirectory,CatalogSales
        from reg_system.identity import AttendeeAuthority
        from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy,SecretValue
        from lfc_foundation.recovery import BackupContext,encrypt_snapshot,restore_snapshot,schema_digest
        from lfc_foundation.values import new_id
        from staff_system.domain import StaffRepository,EventScope as StaffScope,migrate as staff_migrate
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
        from reg_system.domain import RegRepository,EventScope,DomainError,migrate,verify_schema
        from reg_system.domain.migrations import MIGRATIONS
        from reg_system.integration import StaffEventClient
        from reg_system import VERSION

        class CatalogTests(unittest.TestCase):
            def setUp(self):
                self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
                self.root=Path(self.temp.name)
                self.staff_root=self.root/"staff";self.reg_root=self.root/"reg"
                self.org,con,venue,e1,e2,subject,actor=(new_id() for _ in range(7))
                self.scope,self.other=EventScope(self.org,e1),EventScope(self.org,e2)
                with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as store:
                    staff_migrate(store);repo=StaffRepository(store)
                    repo.create_organization(self.org,"Synthetic Org");repo.create_convention(self.org,con,"Synthetic convention")
                    repo.create_venue(self.org,venue,"Synthetic venue")
                    for event in (e1,e2):
                        repo.create_edition(StaffScope(self.org,event),con,venue,"Synthetic event",
                            "2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                        repo.transition(StaffScope(self.org,event),0,"published")
                now=1000
                trust=TrustPolicy("https://service.synthetic.invalid","lfc-staff-api","service")
                issuer=SyntheticAuthority(Config(profile="test"),trust,clock=lambda:now)
                token=issuer.issue(subject,"staff.event.reference").access
                provider=EventReferenceProvider(self.staff_root,trust,issuer,ServiceDirectory(trust.issuer,subject,actor),
                    (Grant(actor,"service",self.org,e1,"staff.event.reference","allow",now+300),),profile="test",clock=lambda:now)
                cert,key=self.root/"cert.pem",self.root/"key.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
                    "-subj","/CN=synthetic-reg-reference","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
                    check=True,capture_output=True,timeout=20)
                server=ReferenceServer(provider,TlsServerPolicy(cert,key),profile="test")
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                def close():
                    server.shutdown();thread.join(3);server.server_close()
                self.addCleanup(close)
                self.client=StaffEventClient(f"https://127.0.0.1:{server.server_port}",lambda:SecretValue(token.encode()),TlsClientPolicy(ca_file=cert),profile="test")
                self.reg=LocalStore(StoreConfig(self.reg_root,"LFC-Reg-System","test"));self.addCleanup(self.reg.close)
                self.assertEqual(migrate(self.reg)["applied"],[1,2,3,4,5,6,7,8,9,10,11,12,13,14]);self.repo=RegRepository(self.reg)
                self.repo.refresh_event(self.scope,self.client,"2027-01-01T00:00:00.000Z")
                self.epoch=1800000000
                self.clock=lambda:self.epoch
                self.staff_trust=TrustPolicy("https://staff.synthetic.invalid","lfc-reg-api","staff",staff_acr="urn:lfc:test:mfa")
                self.staff_issuer=SyntheticAuthority(Config(profile="test"),self.staff_trust,clock=self.clock)
                admin_subject,admin_actor=new_id(),new_id()
                self.admin_token=self.staff_issuer.issue(admin_subject,"reg.catalog.manage").access
                grant=Grant(admin_actor,"staff",self.org,self.scope.event_id,"reg.catalog.manage","allow",1800001000)
                self.admin=CatalogAdmin(self.reg,self.staff_trust,self.staff_issuer,CatalogStaffDirectory(self.staff_trust.issuer,admin_subject,admin_actor),(grant,),clock=self.clock)
                self.attendee_trust=TrustPolicy("https://attendee.synthetic.invalid","lfc-reg-api","attendee")
                self.attendee_issuer=SyntheticAuthority(Config(profile="test"),self.attendee_trust,clock=self.clock)
                parent=self
                class Introspector:
                    def inspect(self,token):
                        claims=parent.attendee_issuer.inspect(token);claims["lfc_account_verified"]=True;return claims
                self.introspector=Introspector()
                self.auth=AttendeeAuthority(self.reg,self.attendee_trust,self.introspector,clock=self.clock)
                self.sales=CatalogSales(self.reg,self.auth,self.client,clock=self.clock)
                self.sessions=[];self.subjects=[]
                for _ in range(2):
                    subject=new_id(); self.subjects.append(subject)
                    access=self.attendee_issuer.issue(subject,"reg.attendee.read-self reg.order.read-self").access
                    actor=self.auth.onboard(access)
                    session=self.auth.open_session(access,"website-attendee")
                    self.repo.create_profile(self.scope,new_id(),actor,"Synthetic attendee","2027-12-01T00:00:00.000Z","2027-01-01T00:00:00.000Z")
                    self.sessions.append((session,access))
                self.pool,self.tier=new_id(),new_id()
                self.assertEqual(self.admin.pool(self.admin_token,self.scope,self.pool,"Synthetic pool",1),"created")
                self.assertEqual(self.admin.tier(self.admin_token,self.scope,self.tier,self.pool,"Synthetic tier",1001,
                    "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee"),"created")

            def reserve(self,sales,index,request,discount=None):
                session,access=self.sessions[index]
                return sales.reserve(session.secret,access,session.client,self.scope,request,self.tier,1,discount)

            def test_price_discount_idempotency_and_capacity(self):
                self.assertEqual(self.admin.discount(self.admin_token,self.scope,new_id(),self.tier,"SAVE10","basis-points",1000,
                    "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z",1),"created")
                self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],1)
                request=new_id()
                first=self.reserve(self.sales,0,request,"SAVE10")
                self.assertEqual(first["subtotal_minor"],1001)
                self.assertEqual(first["discount_minor"],100)
                self.assertEqual(first["total_minor"],901)
                self.assertEqual(self.reserve(self.sales,0,request,"SAVE10"),first)
                self.assertEqual(self.reserve(self.sales,1,request,"SAVE10")["status"],"conflict")
                self.assertEqual(self.reserve(self.sales,1,new_id())["status"],"sold-out")
                self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],0)

            def test_discount_creation_holds_after_owning_staff_closure(self):
                discount=new_id();starts="2027-01-01T00:00:00.000Z";ends="2027-12-01T00:00:00.000Z"
                def put(rid,code,value=1000):
                    return self.admin.discount(self.admin_token,self.scope,rid,self.tier,code,"basis-points",value,starts,ends,2)
                self.assertEqual(put(discount,"SAVE10"),"created")
                self.assertEqual(self.reserve(self.sales,0,new_id(),"SAVE10")["total_minor"],901)
                with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as store:
                    self.assertEqual(StaffRepository(store).transition(StaffScope(self.org,self.scope.event_id),1,"closed"),"updated")
                self.assertEqual(self.repo.refresh_event(self.scope,self.client,self.repo.event(self.scope)["fetched_at"]),"refreshed")
                self.assertEqual(self.repo.event(self.scope)["state"],"closed")
                audit=self.reg.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                self.assertEqual(put(discount,"SAVE10"),"created")
                self.assertEqual(put(new_id(),"NEWCODE"),"event-unavailable")
                self.assertEqual(put(discount,"SAVE10",2000),"event-unavailable")
                self.assertEqual(self.reg.connection.execute("SELECT id,code,value,max_uses FROM ticket_discounts").fetchall(),[(discount,"SAVE10",1000,2)])
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit)
                self.assertEqual(self.reg.connection.execute("PRAGMA foreign_key_check").fetchall(),[])

            def test_catalog_configuration_exact_retry_after_staff_closure(self):
                start="2027-01-01T00:00:00.000Z";end="2027-12-01T00:00:00.000Z"
                def pool(rid,capacity,token=self.admin_token):
                    return self.admin.pool(token,self.scope,rid,"Synthetic pool",capacity)
                def tier(rid,price):
                    return self.admin.tier(self.admin_token,self.scope,rid,self.pool,"Synthetic tier",price,start,end,"verified-attendee")
                def fee(version,tax,amount):
                    return self.admin.fee_policy(self.admin_token,self.scope,version,tax,amount)
                self.assertEqual(fee(1,100,50),"created")
                hold=self.reserve(self.sales,0,new_id())
                self.assertEqual(hold["total_minor"],1001)
                with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as store:
                    self.assertEqual(StaffRepository(store).transition(StaffScope(self.org,self.scope.event_id),1,"closed"),"updated")
                self.assertEqual(self.repo.refresh_event(self.scope,self.client,self.repo.event(self.scope)["fetched_at"]),"refreshed")
                self.assertEqual(self.repo.event(self.scope)["state"],"closed")
                tables=("ticket_pools","ticket_tiers","fee_policies","ticket_holds","lfc_audit_v1")
                def records():
                    return tuple(self.reg.connection.execute("SELECT * FROM "+table+" ORDER BY 1").fetchall() for table in tables)
                before=records()
                for name,call in (("pool",lambda:pool(self.pool,1)),("tier",lambda:tier(self.tier,1001)),("fee",lambda:fee(1,100,50))):
                    with self.subTest(name=name):self.assertEqual(call(),"created")
                self.assertEqual(pool(new_id(),1),"event-unavailable")
                self.assertEqual(pool(self.pool,2),"event-unavailable")
                self.assertEqual(tier(new_id(),1001),"pool-unavailable")
                self.assertEqual(tier(self.tier,1002),"pool-unavailable")
                self.assertEqual(fee(2,100,50),"event-unavailable")
                self.assertEqual(fee(1,200,50),"event-unavailable")
                with self.assertRaises(DomainError):pool(self.pool,1,"synthetic-invalid")
                self.assertEqual(records(),before)
                self.assertEqual(self.reg.connection.execute("PRAGMA foreign_key_check").fetchall(),[])

            def test_reservation_exact_retry_holds_after_session_revocation(self):
                req=new_id();self.assertEqual(self.reserve(self.sales,0,req)["status"],"held")
                session,access=self.sessions[0]
                original=self.auth.session_principal
                def interleave(*args):
                    principal=original(*args)
                    # The initial proof succeeds, then the actual owning
                    # session closure commits before the receipt read.
                    with LocalStore(StoreConfig(self.reg_root,"LFC-Reg-System","test")) as store:
                        authority=AttendeeAuthority(store,self.attendee_trust,self.introspector,clock=self.clock)
                        authority.close_session(session.secret,access,session.client)
                    return principal
                with patch.object(self.auth,"session_principal",side_effect=interleave):
                    with self.assertRaises(DomainError):
                        self.reserve(self.sales,0,req)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM ticket_holds").fetchone()[0],1)

            def test_reservation_exact_retry_does_not_refresh_staff_or_mix_hold_reads(self):
                req=new_id();first=self.reserve(self.sales,0,req)
                reads=[]
                self.reg.connection.set_trace_callback(lambda sql: reads.append(sql) if "ticket_holds" in sql or "order_lines" in sql else None)
                try:
                    with patch.object(self.sales,"_fresh",side_effect=AssertionError("unexpected Staff refresh")):
                        self.assertEqual(self.reserve(self.sales,0,req),first)
                finally:self.reg.connection.set_trace_callback(None)
                self.assertEqual(len(reads),1)
                self.assertIn("order_lines",reads[0])

            def test_concurrent_reservations_never_oversell(self):
                barrier=Barrier(2)
                def worker(index):
                    with LocalStore(StoreConfig(self.reg_root,"LFC-Reg-System","test")) as store:
                        auth=AttendeeAuthority(store,self.attendee_trust,self.introspector,clock=self.clock)
                        sales=CatalogSales(store,auth,self.client,clock=self.clock)
                        barrier.wait(timeout=4)
                        return self.reserve(sales,index,new_id())["status"]
                with ThreadPoolExecutor(max_workers=2) as pool:
                    result=list(pool.map(worker,(0,1)))
                self.assertCountEqual(result,["held","sold-out"])
                self.assertEqual(self.reg.connection.execute("SELECT sum(quantity) FROM ticket_holds").fetchone()[0],1)

            def test_expired_hold_releases_capacity(self):
                request=new_id()
                self.assertEqual(self.reserve(self.sales,0,request)["status"],"held")
                self.epoch+=301
                self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],1)
                for i,subject in enumerate(self.subjects):
                    access=self.attendee_issuer.issue(subject,"reg.attendee.read-self reg.order.read-self").access
                    self.sessions[i]=(self.auth.open_session(access,"website-attendee"),access)
                self.assertEqual(self.reserve(self.sales,0,request)["status"],"expired")
                self.assertEqual(self.reserve(self.sales,1,new_id())["status"],"held")

            def test_cross_event_and_eligibility_and_windows(self):
                with self.assertRaises(DomainError):
                    self.admin.pool(self.admin_token,self.other,new_id(),"Unauthorized",1)
                tier=new_id()
                self.assertEqual(self.admin.tier(self.admin_token,self.scope,tier,self.pool,"Terms",0,
                    "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","terms-v1"),"created")
                s,t=self.sessions[0]
                self.assertEqual(self.sales.reserve(s.secret,t,s.client,self.scope,new_id(),tier,1)["status"],"ineligible")
                future=new_id()
                self.assertEqual(self.admin.tier(self.admin_token,self.scope,future,self.pool,"Future",0,
                    "2027-11-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee"),"created")
                self.assertEqual(self.sales.reserve(s.secret,t,s.client,self.scope,new_id(),future,1)["status"],"not-for-sale")

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CatalogTests))
        sys.path.remove(str(staff))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
