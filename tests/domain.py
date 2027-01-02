"""Actual cross-repository Staff TLS reference and Reg owning profile/consent/restore tests."""
from pathlib import Path
import json
from hashlib import sha256
from zipfile import ZipFile
import os
import subprocess
import sys
import tempfile
from threading import Thread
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
        from lfc_foundation.security import TlsClientPolicy,TlsServerPolicy,SecretValue
        from lfc_foundation.recovery import BackupContext,encrypt_snapshot,restore_snapshot,schema_digest
        from lfc_foundation.values import new_id
        from staff_system.domain import StaffRepository,EventScope as StaffScope,migrate as staff_migrate
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
        from reg_system.domain import RegRepository,EventScope,DomainError,migrate,verify_schema
        from reg_system.domain.migrations import MIGRATIONS
        from reg_system.integration import StaffEventClient
        from reg_system import VERSION

        class DomainTests(unittest.TestCase):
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
                self.now="2026-12-22T07:00:00.000Z";self.review="2027-02-01T00:00:00.000Z"

            def refresh(self):
                return self.repo.refresh_event(self.scope,self.client,self.now)

            def test_actual_scope_revision_and_provider_closure(self):
                self.assertEqual(self.refresh(),"created")
                self.assertEqual(self.refresh(),"refreshed")
                self.assertEqual(self.repo.event(self.scope)["revision"],1)
                self.assertIsNone(self.repo.event(self.other))
                with self.assertRaises(DomainError):self.repo.refresh_event(self.other,self.client,self.now)
                self.assertIsNone(self.repo.event(self.other))
                with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as store:
                    StaffRepository(store).transition(StaffScope(self.org,self.scope.event_id),1,"closed")
                self.assertEqual(self.repo.refresh_event(self.scope,self.client,"2026-12-22T07:01:00.000Z"),"refreshed")
                self.assertEqual(self.repo.event(self.scope)["state"],"closed")
                self.assertEqual(self.repo.event(self.scope)["revision"],2)
                self.assertEqual(self.repo.create_profile(self.scope,new_id(),new_id(),"Synthetic attendee",self.review,self.now),"event-unavailable")

            def test_profile_creation_reconciles_same_scoped_row_under_lock(self):
                self.refresh();attendee,actor=new_id(),new_id()
                args=(self.scope,attendee,actor,"Synthetic attendee",self.review,self.now)
                self.assertEqual(self.repo.create_profile(*args),"created")
                before=self.reg.connection.execute("SELECT * FROM attendees ORDER BY id").fetchall()
                self.assertEqual(self.repo.create_profile(*args),"created")
                self.assertEqual(self.repo.create_profile(self.scope,attendee,actor,"Changed",self.review,self.now),"conflict")
                with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as store:
                    self.assertEqual(StaffRepository(store).transition(StaffScope(self.org,self.scope.event_id),1,"closed"),"updated")
                self.assertEqual(self.repo.refresh_event(self.scope,self.client,"2026-12-22T07:01:00.000Z"),"refreshed")
                self.assertEqual(self.repo.create_profile(*args),"created")
                self.assertEqual(self.repo.create_profile(self.scope,attendee,new_id(),"Synthetic attendee",self.review,self.now),"event-unavailable")
                self.assertEqual(self.reg.connection.execute("SELECT * FROM attendees ORDER BY id").fetchall(),before)

            def test_profile_consent_retention_and_isolation(self):
                self.refresh();attendee,actor=new_id(),new_id()
                self.assertEqual(self.repo.create_profile(self.scope,attendee,actor,"Synthetic attendee",self.review,self.now),"created")
                self.assertIsNone(self.repo.profile(self.scope,attendee,new_id()))
                self.assertIsNone(self.repo.profile(self.other,attendee,actor))
                self.assertEqual(self.repo.profile(self.scope,attendee,actor)["display_name"],"Synthetic attendee")
                self.assertEqual(self.repo.consent(self.scope,attendee,actor,"optional-updates","fixture-v1","granted",self.now,0),"recorded")
                self.assertEqual(self.repo.consent(self.scope,attendee,actor,"optional-updates","fixture-v1","withdrawn",self.now,0),"revision-conflict")
                self.assertEqual(self.repo.consent(self.scope,attendee,actor,"optional-updates","fixture-v1","withdrawn",self.now,1),"recorded")
                self.assertEqual(self.repo.consent(self.other,attendee,actor,"optional-updates","fixture-v1","granted",self.now,0),"denied")
                self.assertEqual(self.repo.retention_due(self.scope,self.now),[])
                self.assertEqual(self.repo.retention_due(self.scope,self.review),[{"attendee_id":attendee,"review_at":self.review}])
                self.assertIsNotNone(self.repo.profile(self.scope,attendee,actor))
                with self.assertRaises(DataError):
                    self.repo.create_profile(self.scope,new_id(),actor,"Duplicate",self.review,self.now)

            def test_migration_backup_restore_preserves_prior_and_newer(self):
                self.refresh()
                original=LocalStore(StoreConfig(self.root/"upgrade","LFC-Reg-System","test"))
                self.addCleanup(original.close)
                MigrationRunner(original).apply((MIGRATIONS[0],))
                ref=self.repo.event(self.scope)
                with original.transaction() as db:
                    db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",tuple(ref[k] for k in ("event_id","org_id","label","starts_at","ends_at","state","revision","contract_version","fetched_at")))
                context=BackupContext("LFC-Reg-System",new_id(),self.now,VERSION,schema_digest(original.connection))
                key=SecretValue(os.urandom(32));snapshot=encrypt_snapshot(original,context,key)
                self.assertEqual(migrate(original)["applied"],[2,3,4,5,6,7,8,9,10,11,12,13,14]);self.assertTrue(verify_schema(original))
                self.assertEqual(RegRepository(original).create_profile(self.scope,new_id(),new_id(),"Newer",self.review,self.now),"created")
                target=self.root/"restored"
                self.assertTrue(restore_snapshot(snapshot,context,key,target)["ready"])
                with LocalStore(StoreConfig(target,"LFC-Reg-System","test")) as recovered:
                    self.assertEqual(recovered.connection.execute("SELECT event_id FROM event_refs").fetchone()[0],self.scope.event_id)
                    self.assertEqual(recovered.connection.execute("SELECT count(*) FROM lfc_schema_migrations").fetchone()[0],1)
                self.assertEqual(original.connection.execute("SELECT count(*) FROM attendees").fetchone()[0],1)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DomainTests))
        sys.path.remove(str(staff))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
