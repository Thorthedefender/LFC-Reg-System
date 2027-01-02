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
        from reg_system.desk import DeskProvider,DeskServer
        from reg_system.portal.domain import Portal
        from reg_system.payments import SyntheticRail,Settlement,Checkout
        from lfc_foundation.identity import SubjectBinding
        from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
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

        class DeskTests(unittest.TestCase):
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
                self.cert,self.key=cert,key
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

            def test_android_staff_desk_lane(self):
                from reg_system.identity.native_staff import ANDROID_STAFF_AUDIENCE
                badges,issued,legacy_token,order,hold=self.setup_badge()
                p=badges.staff.proof(legacy_token)
                trust=TrustPolicy(self.staff_trust.issuer,ANDROID_STAFF_AUDIENCE,"staff",staff_acr=self.staff_trust.staff_acr)
                native=SyntheticAuthority(Config(profile="test"),trust,clock=self.clock)
                token=native.issue(p.subject,"reg.badge.checkin reg.badge.reprint").access
                parent=self
                class Introspect:
                    def inspect(self,value):return (parent.staff_issuer if value==legacy_token else native).inspect(value)
                class BothAudiences(Introspect):
                    def inspect(self,value):
                        claims=super().inspect(value);claims["aud"]=[ANDROID_STAFF_AUDIENCE,parent.staff_trust.audience];return claims
                for configured in (trust,self.staff_trust):
                    denied=DeskProvider(self.reg_root,configured,BothAudiences(),BadgeDirectory(p.issuer,p.subject,p.actor_id),badges.staff.grants,
                        self.client,badges.credential,None,None,profile="test",clock=self.clock)
                    self.assertEqual(denied.invoke(token,self.org,self.scope.event_id,"checkin",new_id(),{"credential":issued["credential"]})[0],403)
                provider=DeskProvider(self.reg_root,trust,Introspect(),BadgeDirectory(p.issuer,p.subject,p.actor_id),badges.staff.grants,
                    self.client,badges.credential,None,None,profile="test",clock=self.clock)
                self.assertEqual(provider.invoke(token,self.org,self.scope.event_id,"finance",self.scope.event_id,{})[0],404)
                with DeskServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        scan=new_id()
                        def call(proof,route="android-staff"):
                            return client.request("POST",f"/{route}/v1/orgs/{self.org}/events/{self.scope.event_id}/checkin/{scan}",
                                payload={"credential":issued["credential"]},authorization="Bearer "+proof,timeout=3).value
                        with self.assertRaises(CommunicationError):call(legacy_token)
                        with self.assertRaises(CommunicationError):call(token,"staff")
                        self.assertEqual(call(token),{"status":"confirmed"})
                        self.assertEqual(call(token),{"status":"confirmed"})
                        with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as store:
                            self.assertEqual(StaffRepository(store).transition(StaffScope(self.org,self.scope.event_id),1,"cancelled"),"updated")
                        self.assertEqual(call(token),{"status":"confirmed"})
                        self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM badge_scans").fetchone(),(1,))
                    finally:server.shutdown();thread.join(3)

            def test_exact_scan_receipt_after_closure(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                principal=badges.staff.proof(staff_token)
                subject,actor=new_id(),new_id()
                trust=self.staff_trust
                mapping={principal.subject:principal.actor_id,subject:actor}
                class Directory:
                    def resolve(self,issuer,subject_id):
                        return SubjectBinding(mapping[subject_id],"staff",True) if issuer==trust.issuer and subject_id in mapping else None
                grants=badges.staff.grants+(Grant(actor,"staff",self.org,self.scope.event_id,"reg.badge.checkin","allow",self.epoch+1000),)
                other_token=self.staff_issuer.issue(subject,"reg.badge.checkin").access
                provider=DeskProvider(self.reg_root,trust,self.staff_issuer,Directory(),grants,self.client,badges.credential,None,None,profile="test",clock=self.clock)
                with DeskServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        qr=issued["credential"];scan=new_id()
                        def call(rid,credential=qr,proof=staff_token,scope=self.scope):
                            return client.request("POST",f"/staff/v1/orgs/{scope.org_id}/events/{scope.event_id}/checkin/{rid}",payload={"credential":credential},authorization="Bearer "+proof,timeout=3).value["status"]
                        self.assertEqual(call(scan),"confirmed")
                        def snapshot():
                            return tuple(self.reg.connection.execute("SELECT * FROM "+table+" ORDER BY 1").fetchall() for table in ("badges","badge_scans","lfc_audit_v1"))
                        before=snapshot()
                        with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as store:
                            self.assertEqual(StaffRepository(store).transition(StaffScope(self.org,self.scope.event_id),1,"closed"),"updated")
                        self.assertEqual(call(scan),"confirmed")
                        self.assertEqual(call(new_id()),"unavailable")
                        self.assertEqual(call(scan,credential=qr+"x"),"unavailable")
                        self.assertEqual(call(scan,proof=other_token),"unavailable")
                        with self.assertRaises(CommunicationError):call(scan,scope=self.other)
                        self.assertEqual(snapshot(),before)
                        self.assertEqual(self.repo.event(self.scope)["state"],"closed")
                        # A grant expiring during a real reference fetch is not
                        # inherited from the earlier request authorization.
                        original_reference=self.client.reference
                        starting_epoch=self.epoch
                        def delayed_reference(scope):
                            result=original_reference(scope)
                            self.epoch+=1001
                            return result
                        self.client.reference=delayed_reference
                        with self.assertRaises(CommunicationError):call(scan)
                        self.assertEqual(snapshot(),before)
                        self.client.reference=original_reference
                        self.epoch=starting_epoch
                        # Reference denial is still not a successful admission receipt.
                        self.client.token_supplier=lambda:SecretValue(b"unavailable")
                        self.assertEqual(call(scan),"unavailable")
                        self.assertEqual(snapshot(),before)
                    finally:server.shutdown();thread.join(3)

            def test_badge_lifecycle_requires_coherent_owning_payment(self):
                from reg_system.webapi import RegistrationProvider,RegistrationServer
                badges,free_badge,staff_token,free_order,free_hold=self.setup_badge()
                session,access=self.sessions[0]
                hold=new_id()
                self.assertEqual(self.sales.reserve(session.secret,access,session.client,self.scope,hold,self.tier,2)["status"],"held")
                order=new_id()
                self.assertEqual(self.checkout(0,self.cart(0,[hold]),order)["state"],"pending")
                sign=Ed25519PrivateKey.generate()
                rail=SyntheticRail(self.root/"badge-eligibility-rail",SecretValue(sign.private_bytes_raw()),profile="test")
                settlement=Settlement(self.reg,sign.public_key().public_bytes_raw(),profile="test")
                payment=new_id()
                self.assertEqual(Checkout(self.reg,self.auth,settlement,rail,self.client,clock=self.clock).pay(
                    session.secret,access,session.client,self.scope,order,payment)["state"],"captured")
                attendee=self.auth.authenticate(access).actor_id
                other_actor=self.auth.authenticate(self.sessions[1][1]).actor_id
                principal=badges.staff.proof(staff_token)
                desk=DeskProvider(self.reg_root,self.staff_trust,self.staff_issuer,
                    BadgeDirectory(principal.issuer,principal.subject,principal.actor_id),badges.staff.grants,
                    self.client,badges.credential,None,None,profile="test",clock=self.clock)
                registration=RegistrationProvider(self.reg_root,self.attendee_trust,self.introspector,self.client,
                    badge_credential=badges.credential,profile="test",clock=self.clock)
                with DeskServer(desk,TlsServerPolicy(self.cert,self.key),profile="test") as staff_server, RegistrationServer(registration,TlsServerPolicy(self.cert,self.key),profile="test") as web_server:
                    servers=(staff_server,web_server)
                    threads=[Thread(target=server.serve_forever,daemon=True) for server in servers]
                    for thread in threads:thread.start()
                    try:
                        clients=[ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1)) for server in servers]
                        def issue(order_id=order,hold_id=hold,slot=1):
                            return clients[1].request("POST",f"/attendee/v1/orgs/{self.org}/events/{self.scope.event_id}/registration/badge-issue",
                                payload={"session":session.secret,"order_id":order_id,"hold_id":hold_id,"slot":slot},authorization="Bearer "+access,timeout=3).value
                        def call(action,resource,body):
                            return clients[0].request("POST",f"/staff/v1/orgs/{self.org}/events/{self.scope.event_id}/{action}/{resource}",payload=body,authorization="Bearer "+staff_token,timeout=3).value
                        issued=issue()
                        self.assertEqual(issued["revision"],1)
                        def immutable():
                            return tuple(self.reg.connection.execute("SELECT * FROM "+name+" ORDER BY 1").fetchall()
                                for name in ("badges","badge_credentials","badge_reissues","reg_orders","payment_intents","settlement_events","ledger_postings","lfc_audit_v1"))
                        for label,column,bad,good in (("payment belongs to other attendee","actor_id",other_actor,attendee),
                                                       ("payment total differs","total_minor",2003,2002)):
                            with self.reg.transaction() as db:
                                db.execute("UPDATE payment_intents SET "+column+"=? WHERE id=?",(bad,payment))
                            try:
                                before=immutable()
                                with self.subTest(case=label,operation="issue existing"):
                                    with self.assertRaises(CommunicationError):issue()
                                    self.assertEqual(immutable(),before)
                                with self.subTest(case=label,operation="issue new slot"):
                                    with self.assertRaises(CommunicationError):issue(slot=2)
                                    self.assertEqual(immutable(),before)
                                with self.subTest(case=label,operation="scan"):
                                    self.assertEqual(call("checkin",new_id(),{"credential":issued["credential"]})["status"],"not-admissible")
                                    self.assertEqual(immutable(),before)
                                with self.subTest(case=label,operation="reissue"):
                                    with self.assertRaises(CommunicationError):call("reissue",issued["badge_id"],{"request_id":new_id()})
                                    self.assertEqual(immutable(),before)
                            finally:
                                with self.reg.transaction() as db:
                                    db.execute("UPDATE payment_intents SET "+column+"=? WHERE id=?",(good,payment))
                        # A free registration with a contradictory positive-value
                        # intent is not a genuinely free order. Fixture only.
                        wrong=new_id()
                        with self.reg.transaction() as db:
                            db.execute("INSERT INTO payment_intents VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                                (wrong,self.org,self.scope.event_id,free_order,attendee,1,0,0,0,"pending",new_id()))
                        try:
                            before=immutable()
                            with self.subTest(case="free registration with unexpected intent"):
                                with self.assertRaises(CommunicationError):issue(free_order,free_hold)
                                self.assertEqual(immutable(),before)
                                self.assertEqual(call("checkin",new_id(),{"credential":free_badge["credential"]})["status"],"not-admissible")
                                self.assertEqual(immutable(),before)
                                with self.assertRaises(CommunicationError):call("reissue",free_badge["badge_id"],{"request_id":new_id()})
                                self.assertEqual(immutable(),before)
                        finally:
                            with self.reg.transaction() as db:
                                db.execute("DELETE FROM payment_intents WHERE id=?",(wrong,))
                        # Restore coherent fixture only; no owning path repairs payment.
                        self.assertTrue(issue()==issued,"Original credential identity not preserved")
                        second=issue(slot=2)
                        self.assertNotEqual(second["badge_id"],issued["badge_id"])
                        self.assertEqual(call("checkin",new_id(),{"credential":issued["credential"]})["status"],"confirmed")
                        replacement=call("reissue",issued["badge_id"],{"request_id":new_id()})
                        self.assertEqual(replacement["revision"],2)
                        self.assertEqual(call("checkin",new_id(),{"credential":replacement["credential"]})["status"],"already-confirmed")
                        self.assertTrue(issue(free_order,free_hold)==free_badge,"Free credential identity not preserved")
                        self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM badge_scans WHERE result='not-admissible'").fetchone(),(3,))
                        self.assertTrue(settlement.reconcile(rail.events())["reconciled"])
                        self.assertEqual(self.reg.connection.execute("PRAGMA foreign_key_check").fetchall(),[])
                    finally:
                        for server,thread in zip(servers,threads):
                            server.shutdown();thread.join(3)

            def test_actual_tls_staff_desk_full_scope(self):
                badges,issued,staff_token,order,hold=self.setup_badge()
                # Separate paid test order for real signed refund flow.
                paid_hold=self.reserve(0);paid_cart=self.cart(0,[paid_hold]);paid_order=new_id()
                self.assertEqual(self.checkout(0,paid_cart,paid_order)["state"],"pending")
                pending_hold=self.reserve(0);pending_cart=self.cart(0,[pending_hold]);pending_order=new_id()
                self.assertEqual(self.checkout(0,pending_cart,pending_order)["state"],"pending")
                key=Ed25519PrivateKey.generate();rail=SyntheticRail(self.root/"rail",SecretValue(key.private_bytes_raw()),profile="test")
                settlement=Settlement(self.reg,key.public_key().public_bytes_raw(),profile="test")
                session,access=self.sessions[0];payment=new_id()
                self.assertEqual(Checkout(self.reg,self.auth,settlement,rail,self.client,clock=self.clock).pay(session.secret,access,session.client,self.scope,paid_order,payment)["state"],"captured")
                attendee_actor=self.auth.authenticate(access).actor_id
                attendee=self.reg.connection.execute("SELECT id FROM attendees WHERE actor_id=?",(attendee_actor,)).fetchone()[0]
                subjects=[new_id(),new_id()];actors=[new_id(),new_id()];mapping=dict(zip(subjects,actors,strict=True))
                trust=self.staff_trust
                class Directory:
                    def resolve(self,issuer,subject):
                        return SubjectBinding(mapping[subject],"staff",True) if issuer==trust.issuer and subject in mapping else None
                actions=("reg.attendee.lookup","reg.registration.manage","reg.badge.checkin","reg.badge.reprint","reg.finance.read","reg.refund.request","reg.refund.execute","reg.export.private")
                grants=tuple(Grant(actor,"staff",self.org,self.scope.event_id,action,"allow",self.epoch+1000) for actor in actors for action in actions)
                tokens=[self.staff_issuer.issue(subject," ".join(actions)).access for subject in subjects]
                provider=DeskProvider(self.reg_root,trust,self.staff_issuer,Directory(),grants,self.client,badges.credential,rail,key.public_key().public_bytes_raw(),profile="test",clock=self.clock)
                # Candidate contract is not registered in the current Desk.
                self.assertEqual(provider.invoke(tokens[0],self.org,self.scope.event_id,"admission-summary",self.scope.event_id,{}),(404,{"code":"NOT_FOUND"}))
                with DeskServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        def call(action,rid,body=None,index=0,scope=None):
                            scope=scope or self.scope
                            return client.request("POST",f"/staff/v1/orgs/{scope.org_id}/events/{scope.event_id}/{action}/{rid}",payload=body or {},authorization="Bearer "+tokens[index],timeout=3).value
                        lookup=call("lookup",attendee);self.assertEqual(lookup["attendee_id"],attendee)
                        self.assertNotIn("actor_id",lookup);self.assertNotIn("credential",lookup["badges"][0])
                        with self.assertRaises(CommunicationError):call("lookup",attendee,scope=self.other)
                        self.assertEqual(call("adjust",attendee,{"display_name":"Synthetic correction","expected_revision":0})["status"],"updated")
                        self.assertEqual(call("lookup",attendee)["display_name"],"Synthetic correction")
                        reissue=call("reissue",issued["badge_id"],{"request_id":new_id()})
                        self.assertEqual(call("checkin",new_id(),{"credential":issued["credential"]})["status"],"revoked-or-unknown")
                        scan=new_id()
                        self.assertEqual(call("checkin",scan,{"credential":reissue["credential"]})["status"],"confirmed")
                        self.assertEqual(call("checkin",scan,{"credential":reissue["credential"]})["status"],"confirmed")
                        self.assertEqual(call("cancel-pending",pending_order)["status"],"cancelled")
                        self.assertEqual(call("cancel-pending",paid_order)["status"],"confirmed")
                        privacy_request=new_id()
                        self.assertEqual(Portal(self.auth,clock=self.clock).privacy(session.secret,access,session.client,self.scope,attendee,privacy_request,"delete-review")["status"],"pending")
                        queue=call("privacy-queue",self.scope.event_id)
                        self.assertEqual(queue["requests"][0]["request_id"],privacy_request)
                        self.assertNotIn("display_name",queue["requests"][0])
                        with self.assertRaises(CommunicationError):call("privacy-review",privacy_request,{"decision":"delete-now"})
                        with self.assertRaises(CommunicationError):call("privacy-queue",self.other.event_id,scope=self.other)
                        self.assertEqual(call("privacy-review",privacy_request,{"decision":"refer-to-owner"})["status"],"reviewed")
                        self.assertEqual(call("privacy-review",privacy_request,{"decision":"refer-to-owner"})["status"],"reviewed")
                        self.assertEqual(call("privacy-review",privacy_request,{"decision":"retain-for-policy-review"},index=1)["status"],"conflict")
                        self.assertEqual(call("privacy-queue",self.scope.event_id)["requests"][0]["state"],"reviewed")
                        self.assertIsNotNone(self.reg.connection.execute("SELECT id FROM attendees WHERE id=?",(attendee,)).fetchone())
                        self.assertEqual(call("finance",self.scope.event_id)["captured_minor"],1001)
                        proof=call("settlement-status",paid_order)
                        self.assertTrue(proof["verified"]);self.assertTrue(proof["nonrefunded_settlement"])
                        self.assertEqual(proof["total_minor"],1001)
                        with self.assertRaises(CommunicationError):call("settlement-status",paid_order,scope=self.other)
                        with self.assertRaises(CommunicationError):call("reconciliation",self.other.event_id,scope=self.other)
                        self.assertFalse(call("settlement-status",pending_order)["nonrefunded_settlement"])
                        summary=call("reconciliation",self.scope.event_id)
                        self.assertTrue(summary["reconciled"]);self.assertEqual(summary["mismatch_count"],0)

                        refund=new_id()
                        self.assertEqual(call("refund-request",refund,{"payment_id":payment,"amount_minor":100})["status"],"requested")
                        self.assertFalse(call("settlement-status",paid_order)["nonrefunded_settlement"])
                        self.assertEqual(call("reconciliation",self.scope.event_id)["pending_refund_count"],1)
                        self.assertEqual(call("refund-approve",refund)["status"],"denied")
                        self.assertEqual(call("refund-approve",refund,index=1)["status"],"approved")
                        with self.subTest(stage="approved refund request receipt"):
                            self.assertEqual(call("refund-request",refund,{"payment_id":payment,"amount_minor":100})["status"],"approved")
                        self.assertEqual(call("refund-execute",refund)["status"],"settled")
                        with self.subTest(stage="settled partial refund receipt"):
                            self.assertEqual(call("refund-request",refund,{"payment_id":payment,"amount_minor":100})["status"],"settled")
                        self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM refund_requests").fetchone()[0],1)
                        self.assertEqual(call("finance",self.scope.event_id)["refunded_minor"],100)
                        proof=call("settlement-status",paid_order)
                        self.assertTrue(proof["verified"]);self.assertFalse(proof["nonrefunded_settlement"])
                        self.assertEqual(proof["refunded_minor"],100)
                        self.assertEqual(call("reconciliation",self.scope.event_id)["net_minor"],901)
                        # Tamper only isolated fixture postings; signed reconciliation cannot treat this as valid.
                        with self.reg.transaction() as db:
                            db.execute("UPDATE ledger_postings SET amount_minor=amount_minor+1 WHERE account='synthetic_clearing'")
                        self.assertFalse(call("settlement-status",paid_order)["verified"])
                        self.assertFalse(call("reconciliation",self.scope.event_id)["reconciled"])
                        with self.reg.transaction() as db:
                            db.execute("UPDATE ledger_postings SET amount_minor=amount_minor-1 WHERE account='synthetic_clearing'")
                        self.assertTrue(call("reconciliation",self.scope.event_id)["reconciled"])

                        export=new_id()
                        self.assertEqual(call("export-request",export)["status"],"requested")
                        with self.assertRaises(CommunicationError):call("export",export)
                        self.assertEqual(call("export-approve",export,index=1)["status"],"approved")
                        result=call("export",export);self.assertEqual(len(result["attendees"]),2)
                        self.assertEqual(set(result["attendees"][0]),{"attendee_id","display_name"})
                        with self.assertRaises(CommunicationError):call("export",export)
                        # Isolated encrypted current-schema restore: records and signed postings preserved, no real store overwritten.
                        context=BackupContext("LFC-Reg-System",new_id(),"2027-01-15T00:00:00.000Z",VERSION,schema_digest(self.reg.connection))
                        backup_key=SecretValue(os.urandom(32))
                        snapshot=encrypt_snapshot(self.reg,context,backup_key)
                        target=self.root/"full-restore"
                        self.assertTrue(restore_snapshot(snapshot,context,backup_key,target)["ready"])
                        with LocalStore(StoreConfig(target,"LFC-Reg-System","test")) as recovered:
                            self.assertTrue(verify_schema(recovered))
                            for table in ("attendees","reg_orders","payment_intents","settlement_events","ledger_postings","privacy_review_receipts"):
                                self.assertEqual(recovered.connection.execute("SELECT count(*) FROM "+table).fetchone(),
                                                 self.reg.connection.execute("SELECT count(*) FROM "+table).fetchone())

                    finally:server.shutdown();thread.join(3)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DeskTests))
        sys.path.remove(str(staff))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
