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
    with tempfile.TemporaryDirectory(prefix="lfc-reg-crossrepo-") as artifact_root, verified_foundation(candidate):
        staff=Path(artifact_root)/"staff.pyz";staff.write_bytes(raw);sys.path.insert(0,str(staff))
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig,MigrationRunner,DataError
        from lfc_foundation.identity import SyntheticAuthority,TrustPolicy
        from lfc_foundation.permissions import Grant
        from reg_system.catalog import CatalogAdmin,CatalogStaffDirectory,CatalogSales
        from reg_system.orders import Orders
        from reg_system.badges import Badges,BadgeStaff,BadgeDirectory
        from reg_system.badges.credential import BadgeCredential
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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

        class BadgeTests(unittest.TestCase):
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
                            "2027-01-15T00:00:00.000Z","2027-01-16T00:00:00.000Z")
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
                self.assertEqual(self.admin.pool(self.admin_token,self.scope,self.pool,"Synthetic pool",3),"created")
                self.assertEqual(self.admin.tier(self.admin_token,self.scope,self.tier,self.pool,"Synthetic tier",1001,
                    "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee"),"created")

                self.orders=Orders(self.reg,self.auth,self.client,clock=self.clock)

            def reserve(self,index,tier=None):
                session,access=self.sessions[index];hold=new_id()
                result=self.sales.reserve(session.secret,access,session.client,self.scope,hold,tier or self.tier,1)
                self.assertEqual(result["status"],"held")
                return hold

            def cart(self,index,holds):
                session,access=self.sessions[index];cart=new_id()
                self.assertEqual(self.orders.create_cart(session.secret,access,session.client,self.scope,cart),"created")
                for hold in holds:
                    self.assertEqual(self.orders.add(session.secret,access,session.client,self.scope,cart,hold),"added")
                return cart

            def checkout(self,index,cart,order):
                session,access=self.sessions[index]
                return self.orders.checkout(session.secret,access,session.client,self.scope,cart,order)

            def setup_badge(self):
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                tier=new_id()
                self.admin.tier(self.admin_token,self.scope,tier,self.pool,"Free",0,"2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee")
                hold=self.reserve(0,tier);cart=self.cart(0,[hold]);order=new_id()
                self.assertEqual(self.checkout(0,cart,order)["state"],"confirmed")
                subject,actor=new_id(),new_id()
                staff_token=self.staff_issuer.issue(subject,"reg.badge.checkin reg.badge.reprint").access
                grants=tuple(Grant(actor,"staff",self.org,self.scope.event_id,action,"allow",self.epoch+1000) for action in ("reg.badge.checkin","reg.badge.reprint"))
                staff=BadgeStaff(self.staff_trust,self.staff_issuer,BadgeDirectory(self.staff_trust.issuer,subject,actor),grants,clock=self.clock,profile="test")
                key=Ed25519PrivateKey.generate()
                credential=BadgeCredential(SecretValue(key.private_bytes_raw()),key.public_key().public_bytes_raw(),profile="test")
                badges=Badges(self.reg,self.auth,staff,self.client,credential,clock=self.clock)
                session,access=self.sessions[0]
                issued=badges.issue(session.secret,access,session.client,self.scope,order,hold,1)
                return badges,issued,staff_token,order,hold

            def test_issue_replay_reissue_and_exact_once_scan(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                self.assertIsNotNone(issued);self.assertTrue(issued["credential"].startswith("LFCB1."))
                session,access=self.sessions[0]
                self.assertEqual(badges.issue(session.secret,access,session.client,self.scope,order,hold,1),issued)
                self.assertIsNone(badges.issue(session.secret,access,session.client,self.scope,order,hold,2))
                other,other_access=self.sessions[1]
                self.assertIsNone(badges.issue(other.secret,other_access,other.client,self.scope,order,hold,1))
                request=new_id()
                reissued=badges.reissue(staff_token,self.scope,issued["badge_id"],request)
                self.assertEqual(reissued["revision"],2)
                self.assertEqual(badges.reissue(staff_token,self.scope,issued["badge_id"],request),reissued)
                self.assertEqual(badges.scan(staff_token,self.scope,new_id(),issued["credential"]),"revoked-or-unknown")
                scan=new_id()
                self.assertEqual(badges.scan(staff_token,self.scope,scan,reissued["credential"]),"confirmed")
                self.assertEqual(badges.scan(staff_token,self.scope,scan,reissued["credential"]),"confirmed")
                self.assertEqual(badges.scan(staff_token,self.scope,new_id(),reissued["credential"]),"already-confirmed")
                third=badges.reissue(staff_token,self.scope,issued["badge_id"],new_id())
                self.assertEqual(badges.scan(staff_token,self.scope,new_id(),third["credential"]),"already-confirmed")
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM badges WHERE checked_in_at IS NOT NULL").fetchone()[0],1)
                # Report uses committed records, not transient UI responses.
                # Retrying the same operation does not inflate throughput.
                from reg_system.reporting.admissions import admission_metrics
                with self.reg.transaction() as db:
                    report=admission_metrics(db,self.scope,badges.now())
                recent=report["windows"]["last_1m"]
                self.assertEqual((recent["recorded_rows"],recent["unique_confirmed_badges"],
                                  recent["duplicate_rows"],recent["rejected_rows"]),(4,1,2,1))
                self.assertTrue(report["record_integrity"])

            def test_scan_deadline_rechecked_after_eligibility(self):
                from lfc_foundation.values import parse_timestamp
                badges,issued,staff_token,order,hold=self.setup_badge()
                original=badges._eligible
                def finish_eligibility(*args):
                    result=original(*args)
                    self.epoch=int(parse_timestamp("2027-01-16T00:00:00.000Z").timestamp())
                    return result
                badges._eligible=finish_eligibility
                audit_before=self.reg.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                scan=new_id()
                self.assertEqual(badges.scan(staff_token,self.scope,scan,issued["credential"]),"not-admissible")
                self.assertIsNone(self.reg.connection.execute("SELECT checked_in_at FROM badges WHERE id=?",(issued["badge_id"],)).fetchone()[0])
                self.assertEqual(self.reg.connection.execute("SELECT result FROM badge_scans WHERE id=?",(scan,)).fetchone(),("not-admissible",))
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit_before)

            def test_confirmed_badge_and_scan_share_observation(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                original=badges.audit
                def delayed_audit(*args,**kwargs):
                    self.epoch+=2
                    return original(*args,**kwargs)
                badges.audit=delayed_audit
                scan=new_id()
                self.assertEqual(badges.scan(staff_token,self.scope,scan,issued["credential"]),"confirmed")
                marker,recorded=self.reg.connection.execute(
                    "SELECT b.checked_in_at,s.scanned_at FROM badges b JOIN badge_scans s ON s.badge_id=b.id WHERE s.id=?",(scan,)).fetchone()
                self.assertEqual(marker,recorded)
                records=[json.loads(row[0]) for row in self.reg.connection.execute("SELECT payload FROM lfc_audit_v1")]
                self.assertEqual([r["timestamp"] for r in records if r["action"]=="reg.badge.checkin" and r["resource_id"]==issued["badge_id"]],[marker])
                from reg_system.reporting.admissions import admission_metrics
                with self.reg.transaction() as db:
                    result=admission_metrics(db,self.scope,marker)
                self.assertTrue(result["record_integrity"])
                self.assertEqual(result["windows"]["all"]["unique_confirmed_badges"],1)

            def test_concurrent_scans_admit_once(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                barrier=Barrier(2)
                def scan(_):
                    with LocalStore(StoreConfig(self.reg_root,"LFC-Reg-System","test")) as store:
                        other=Badges(store,None,badges.staff,self.client,badges.credential,clock=self.clock)
                        barrier.wait(timeout=3)
                        return other.scan(staff_token,self.scope,new_id(),issued["credential"])
                with ThreadPoolExecutor(max_workers=2) as pool:
                    results=list(pool.map(scan,(1,2)))
                self.assertCountEqual(results,["confirmed","already-confirmed"])
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM badge_scans WHERE result='confirmed'").fetchone()[0],1)

            def test_invalid_signature_scope_and_scan_replay_conflict(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                qr=issued["credential"]
                invalid=qr[:-2]+("A" if qr[-2]!="A" else "B")+qr[-1]
                scan=new_id()
                self.assertEqual(badges.scan(staff_token,self.scope,scan,invalid),"invalid")
                self.assertEqual(badges.scan(staff_token,self.scope,scan,qr),"conflict")
                with self.assertRaises(DomainError):badges.scan(staff_token,self.other,new_id(),qr)
                self.assertIsNone(self.reg.connection.execute("SELECT checked_in_at FROM badges").fetchone()[0])
                self.assertNotIn(qr,str(self.reg.connection.execute("SELECT * FROM badge_credentials").fetchall()))

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(BadgeTests))
        sys.path.remove(str(staff))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
