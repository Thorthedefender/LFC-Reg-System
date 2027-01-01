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
        from reg_system.offline import OfflineAdmission,DeviceQueue,SignedBundle
        from reg_system.offline.transport import OfflineProvider,OfflineServer
        from reg_system.offline.wire import lease_from_wire,bundle_from_wire,bundle_wire
        from reg_system.offline.bundle import sign_bundle
        from lfc_foundation.offline import SyncOutcome
        from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
        from lfc_foundation.offline import SyncUnavailable,OfflineError
        from lfc_foundation.security import SecretValue
        import os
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

        class OfflineTests(unittest.TestCase):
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
                self.cert,self.key=cert,key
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

            def provision(self,badges,staff_token):
                key=Ed25519PrivateKey.generate()
                owner=OfflineAdmission(self.reg,badges.staff,self.client,badges,SecretValue(key.private_bytes_raw()),clock=self.clock)
                device=new_id()
                self.assertEqual(owner.enroll(staff_token,self.scope,device),"enrolled")
                lease,bundle=owner.issue(staff_token,self.scope,device,300)
                cache_key=SecretValue(os.urandom(32));queue_key=SecretValue(os.urandom(32))
                root=self.root/("device-"+device)
                queue=DeviceQueue(root,lease,key.public_key().public_bytes_raw(),cache_key,queue_key,bundle=bundle,profile="test")
                return owner,device,lease,queue,root,key,cache_key,queue_key,bundle

            def test_encrypted_queue_outage_lost_ack_and_durable_replay(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                owner,device,lease,queue,root,key,cache_key,queue_key,bundle=self.provision(badges,staff_token)
                op=queue.scan(issued["credential"],now=self.epoch)
                self.assertEqual(op.status,"pending")
                self.assertIsNone(self.reg.connection.execute("SELECT checked_in_at FROM badges").fetchone()[0])
                self.assertNotIn(issued["badge_id"].encode(),(root/"dataset.lfc").read_bytes())
                self.assertIsNone(queue.scan(issued["credential"],now=lease.expires_at))
                with self.assertRaises(DomainError):DeviceQueue(self.root/"wrong-signature",lease,key.public_key().public_bytes_raw(),cache_key,queue_key,bundle=SignedBundle(bundle.raw,bytes(64)),profile="test")
                self.assertNotIn(issued["badge_id"].encode(),(root/"queue.lfc").read_bytes())
                reopened=DeviceQueue(root,lease,key.public_key().public_bytes_raw(),cache_key,queue_key,profile="test")
                self.assertEqual(reopened.queue.snapshot()[0].id,op.id)
                class Down:
                    def apply(self,*a,**k):raise SyncUnavailable()
                self.assertEqual(reopened.queue.sync(Down(),now=self.epoch)["pending"],1)
                adapter=owner.sync_adapter(staff_token,device)
                class Lost:
                    def apply(self,*args,**kwargs):
                        adapter.apply(*args,**kwargs)
                        raise SyncUnavailable()
                self.assertEqual(reopened.queue.sync(Lost(),now=self.epoch)["pending"],1)
                self.assertIsNotNone(self.reg.connection.execute("SELECT checked_in_at FROM badges").fetchone()[0])
                self.assertEqual(reopened.queue.sync(adapter,now=self.epoch)["pending"],0)
                self.assertEqual(reopened.queue.snapshot()[0].status,"confirmed")
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM offline_sync_results").fetchone()[0],1)

            def test_sync_lease_expiry_during_eligibility(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                owner,device,lease,queue,*_=self.provision(badges,staff_token)
                op=queue.scan(issued["credential"],now=self.epoch)
                original=badges._eligible
                def slow_eligibility(*args):
                    result=original(*args)
                    self.epoch=lease.expires_at
                    return result
                badges._eligible=slow_eligibility
                adapter=owner.sync_adapter(staff_token,device)
                before=self.reg.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
                outcome=adapter.apply(lease,op,now=op.created_at)
                self.assertEqual((outcome.status,outcome.code,outcome.revision),("rejected","LEASE_EXPIRED",None))
                self.assertIsNone(self.reg.connection.execute("SELECT checked_in_at FROM badges").fetchone()[0])
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM badge_scans").fetchone()[0],0)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],before)
                self.assertEqual(adapter.apply(lease,op,now=op.created_at),outcome)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM offline_sync_results").fetchone()[0],1)

            def test_sync_records_one_server_observation_not_device_arrival(self):
                from unittest.mock import patch
                from lfc_foundation.diagnostic import SqliteAudit
                from lfc_foundation.values import parse_timestamp
                from reg_system.reporting.admissions import admission_metrics
                badges,issued,staff_token,order,hold=self.setup_badge()
                owner,device,lease,queue,*_=self.provision(badges,staff_token)
                op=queue.scan(issued["credential"],now=self.epoch)
                self.epoch+=30
                original=SqliteAudit.append
                def delayed_audit(audit,record):
                    self.epoch+=2
                    return original(audit,record)
                with patch.object(SqliteAudit,"append",delayed_audit):
                    result=owner.sync_adapter(staff_token,device).apply(lease,op,now=op.created_at)
                self.assertEqual(result.status,"confirmed")
                marker,recorded=self.reg.connection.execute("SELECT b.checked_in_at,s.scanned_at FROM badges b JOIN badge_scans s ON b.id=s.badge_id WHERE s.id=?",(op.id,)).fetchone()
                self.assertEqual(marker,recorded)
                self.assertEqual(int(parse_timestamp(marker).timestamp()),op.created_at+30)
                records=[json.loads(row[0]) for row in self.reg.connection.execute("SELECT payload FROM lfc_audit_v1")]
                self.assertEqual([r["timestamp"] for r in records if r["action"]=="reg.badge.checkin" and r["resource_id"]==issued["badge_id"]],[marker])
                with self.reg.transaction() as db:report=admission_metrics(db,self.scope,marker)
                self.assertTrue(report["record_integrity"])
                self.assertEqual(report["windows"]["all"]["reconciled_confirmed_badges"],1)
                self.assertEqual(report["windows"]["all"]["direct_confirmed_badges"],0)
                self.assertFalse(report["arrival_time_verified"])

            def test_android_device_lane_and_proof_isolation(self):
                from reg_system.identity.native_staff import ANDROID_STAFF_AUDIENCE
                badges,issued,legacy_token,order,hold=self.setup_badge()
                p=badges.staff.proof(legacy_token)
                key=Ed25519PrivateKey.generate()
                native_trust=TrustPolicy(self.staff_trust.issuer,ANDROID_STAFF_AUDIENCE,"staff",staff_acr=self.staff_trust.staff_acr)
                native=SyntheticAuthority(Config(profile="test"),native_trust,clock=self.clock)
                token=native.issue(p.subject,"reg.badge.checkin").access
                parent=self
                class Introspect:
                    def inspect(self,value):return (parent.staff_issuer if value==legacy_token else native).inspect(value)
                proof=Introspect()
                args=(BadgeDirectory(p.issuer,p.subject,p.actor_id),badges.staff.grants,self.client,badges.credential,SecretValue(key.private_bytes_raw()))
                legacy=OfflineProvider(self.reg_root,self.staff_trust,proof,*args,profile="test",clock=self.clock)
                android=OfflineProvider(self.reg_root,native_trust,proof,*args,profile="test",clock=self.clock)
                device_old,device_new=new_id(),new_id()
                self.assertEqual(legacy.invoke(legacy_token,self.org,self.scope.event_id,device_old,"enroll",{})[1],{"state":"enrolled"})
                self.assertEqual(android.invoke(token,self.org,self.scope.event_id,device_old,"enroll",{})[1],{"state":"denied"})
                self.assertEqual(android.invoke(token,self.org,self.scope.event_id,device_old,"lease",{"ttl":300})[0],403)
                with OfflineServer(android,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        def call(command,body,cred=token,route="android-staff"):
                            return client.request("POST",f"/{route}/v1/orgs/{self.org}/events/{self.scope.event_id}/offline/{device_new}/{command}",
                                payload=body,authorization="Bearer "+cred,timeout=3).value
                        with self.assertRaises(CommunicationError):call("enroll",{},legacy_token)
                        with self.assertRaises(CommunicationError):call("enroll",{},token,"staff")
                        self.assertEqual(call("enroll",{}),{"state":"enrolled"})
                        self.assertEqual(legacy.invoke(legacy_token,self.org,self.scope.event_id,device_new,"enroll",{})[1],{"state":"denied"})
                        self.assertEqual(legacy.invoke(legacy_token,self.org,self.scope.event_id,device_new,"lease",{"ttl":300})[0],403)
                        info=call("lease",{"ttl":300});lease=lease_from_wire(info["lease"]);bundle=bundle_from_wire(info["bundle"])
                        q=DeviceQueue(self.root/"android-fixture",lease,key.public_key().public_bytes_raw(),SecretValue(os.urandom(32)),SecretValue(os.urandom(32)),bundle=bundle,profile="test")
                        op=q.scan(issued["credential"],now=self.epoch);body={"lease":lease.wire(),"operation":op.wire()}
                        wrong=legacy.invoke(legacy_token,self.org,self.scope.event_id,device_new,"sync",body)
                        self.assertEqual(wrong[1]["status"],"rejected")
                        response=call("sync",body);self.assertEqual(response["status"],"confirmed")
                        self.assertEqual(call("sync",body),response)
                        self.assertEqual(legacy.invoke(legacy_token,self.org,self.scope.event_id,device_new,"sync",body)[1]["status"],"rejected")
                        self.assertEqual(call("revoke",{}),{"state":"revoked"})
                    finally:server.shutdown();thread.join(3)

            def test_actual_tls_offline_wire_and_full_dataset(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                p=badges.staff.proof(staff_token);key=Ed25519PrivateKey.generate();device=new_id()
                source=OfflineProvider(self.reg_root,self.staff_trust,self.staff_issuer,BadgeDirectory(p.issuer,p.subject,p.actor_id),
                    badges.staff.grants,self.client,badges.credential,SecretValue(key.private_bytes_raw()),profile="test",clock=self.clock)
                with OfflineServer(source,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        def call(command,body,scope=self.scope):
                            return client.request("POST",f"/staff/v1/orgs/{scope.org_id}/events/{scope.event_id}/offline/{device}/{command}",
                                payload=body,authorization="Bearer "+staff_token,timeout=3).value
                        self.assertEqual(call("enroll",{}),{"state":"enrolled"})
                        info=call("lease",{"ttl":300})
                        lease=lease_from_wire(info["lease"]);bundle=bundle_from_wire(info["bundle"])
                        cache_key=SecretValue(os.urandom(32));queue_key=SecretValue(os.urandom(32))
                        queue=DeviceQueue(self.root/"network-device",lease,key.public_key().public_bytes_raw(),cache_key,queue_key,bundle=bundle,profile="test")
                        op=queue.scan(issued["credential"],now=self.epoch)
                        with self.assertRaises(CommunicationError):call("sync",{"lease":lease.wire(),"operation":op.wire()},self.other)
                        class Remote:
                            def apply(_,l,o,*,now):
                                result=call("sync",{"lease":l.wire(),"operation":o.wire()})
                                return SyncOutcome(**result)
                        remote=Remote()
                        class Lost:
                            def apply(_,l,o,*,now):
                                remote.apply(l,o,now=now);raise SyncUnavailable()
                        self.assertEqual(queue.queue.sync(Lost(),now=self.epoch)["pending"],1)
                        self.assertEqual(queue.queue.sync(remote,now=self.epoch)["pending"],0)
                        self.assertEqual(queue.queue.snapshot()[0].status,"confirmed")
                        self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM offline_sync_results").fetchone()[0],1)
                        # Full permitted size formerly exceeded canonical single-string limit.
                        rows=[{"badge_id":new_id(),"revision":2,"token_sha256":sha256(str(i).encode()).hexdigest()} for i in range(256)]
                        large=sign_bundle(lease,rows,SecretValue(key.private_bytes_raw()))
                        self.assertGreater(len(large.raw.hex()),16384)
                        self.assertEqual(bundle_from_wire(bundle_wire(large)),large)
                        large_device=DeviceQueue(self.root/"full-fixture",lease,key.public_key().public_bytes_raw(),SecretValue(os.urandom(32)),SecretValue(os.urandom(32)),bundle=large,profile="test")
                        self.assertEqual(len(large_device.index),256)
                        self.assertEqual(call("revoke",{}),{"state":"revoked"})
                    finally:server.shutdown();thread.join(3)

            def test_conflict_revocation_and_cache_tamper(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                owner,device,lease,queue,root,key,cache_key,queue_key,bundle=self.provision(badges,staff_token)
                op=queue.scan(issued["credential"],now=self.epoch)
                self.assertEqual(badges.scan(staff_token,self.scope,new_id(),issued["credential"]),"confirmed")
                self.assertEqual(queue.queue.sync(owner.sync_adapter(staff_token,device),now=self.epoch)["pending"],0)
                self.assertEqual(queue.queue.snapshot()[0].status,"conflict")
                # Separate fresh fixture badge for a revoked lease before synchronization.
                tier=new_id();self.admin.tier(self.admin_token,self.scope,tier,self.pool,"Free second",0,"2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee")
                hold2=self.reserve(0,tier);cart=self.cart(0,[hold2]);order2=new_id();self.checkout(0,cart,order2)
                session,access=self.sessions[0];second=badges.issue(session.secret,access,session.client,self.scope,order2,hold2,1)
                owner2,device2,lease2,queue2,root2,k2,ck2,qk2,bundle2=self.provision(badges,staff_token)
                queue2.scan(second["credential"],now=self.epoch)
                self.assertEqual(owner2.revoke(staff_token,self.scope,device2),"revoked")
                self.assertEqual(queue2.queue.sync(owner2.sync_adapter(staff_token,device2),now=self.epoch)["pending"],0)
                self.assertEqual(queue2.queue.snapshot()[0].result_code,"LEASE_REVOKED")
                path=root2/"dataset.lfc";raw=path.read_bytes();path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                with self.assertRaises(OfflineError):
                    DeviceQueue(root2,lease2,k2.public_key().public_bytes_raw(),ck2,qk2,profile="test")

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(OfflineTests))
        sys.path.remove(str(staff))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
