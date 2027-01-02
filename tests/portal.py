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
    with tempfile.TemporaryDirectory(prefix="lfc-reg-crossrepo-") as artifact_root, verified_foundation(candidate):
        staff=Path(artifact_root)/"staff.pyz";staff.write_bytes(raw);sys.path.insert(0,str(staff))
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig,MigrationRunner,DataError
        from lfc_foundation.identity import SyntheticAuthority,TrustPolicy
        from lfc_foundation.permissions import Grant
        from reg_system.catalog import CatalogAdmin,CatalogStaffDirectory,CatalogSales
        from reg_system.orders import Orders
        from reg_system.portal import PortalProvider,PortalServer
        from reg_system.payments import SyntheticRail,Settlement,Checkout
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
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

        class PortalTests(unittest.TestCase):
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

            def test_receipt_never_mixes_pending_order_with_later_capture(self):
                from reg_system.portal.domain import Portal
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                order=new_id();cart=self.cart(0,[self.reserve(0)])
                self.assertEqual(self.checkout(0,cart,order)["state"],"pending")
                signing=Ed25519PrivateKey.generate()
                rail=SyntheticRail(self.root/"snapshot-rail",SecretValue(signing.private_bytes_raw()),profile="test")
                settlement=Settlement(self.reg,signing.public_key().public_bytes_raw(),profile="test")
                checkout=Checkout(self.reg,self.auth,settlement,rail,self.client,clock=self.clock)
                session,access=self.sessions[0]
                args=(session.secret,access,session.client,self.scope,order)
                portal=Portal(self.auth,clock=self.clock)
                read=portal.orders.read

                def settle_between_reads(*args,**kwargs):
                    observed=read(*args,**kwargs)
                    self.assertEqual(observed["state"],"pending")
                    self.assertEqual(checkout.pay(*args,new_id())["state"],"captured")
                    return observed

                with patch.object(portal.orders,"read",side_effect=settle_between_reads):
                    snapshot=portal.order_view(*args)
                self.assertEqual((snapshot["status"],snapshot["payment_status"],snapshot["captured_minor"],snapshot["receipt_available"]),
                                 ("pending","pending",0,False))
                refreshed=portal.order_view(*args)
                self.assertEqual((refreshed["status"],refreshed["payment_status"],refreshed["captured_minor"],refreshed["receipt_available"]),
                                 ("confirmed","captured",1001,True))

            def test_receipt_lines_belong_to_same_observation(self):
                from reg_system.portal.domain import Portal
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                order=new_id();cart=self.cart(0,[self.reserve(0)])
                self.assertEqual(self.checkout(0,cart,order)["state"],"pending")
                session,access=self.sessions[0]
                args=(session.secret,access,session.client,self.scope,order)
                portal=Portal(self.auth,clock=self.clock)
                read=portal.orders.read
                def rename_after_observation(*args,**kwargs):
                    observed=read(*args,**kwargs)
                    with LocalStore(StoreConfig(self.reg_root,"LFC-Reg-System","test")) as writer:
                        with writer.transaction() as db:
                            db.execute("UPDATE ticket_tiers SET name=? WHERE id=?",("New synthetic tier name",self.tier))
                    return observed
                with patch.object(portal.orders,"read",side_effect=rename_after_observation):
                    snapshot=portal.order_view(*args)
                self.assertEqual(snapshot["items"][0]["label"],"Synthetic tier")
                self.assertEqual(portal.order_view(*args)["items"][0]["label"],"New synthetic tier name")
                self.assertNotIn("_receipt_lines",snapshot)

            def test_receipt_requires_live_local_session_after_initial_proof(self):
                from reg_system.portal.domain import Portal
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                order=new_id();cart=self.cart(0,[self.reserve(0)])
                self.assertEqual(self.checkout(0,cart,order)["state"],"pending")
                session,access=self.sessions[0]
                args=(session.secret,access,session.client,self.scope,order)
                portal=Portal(self.auth,clock=self.clock)
                original=self.auth.session_principal
                def close_after_proof(*args):
                    principal=original(*args)
                    with LocalStore(StoreConfig(self.reg_root,"LFC-Reg-System","test")) as writer:
                        AttendeeAuthority(writer,self.attendee_trust,self.introspector,clock=self.clock).close_session(session.secret,access,session.client)
                    return principal
                with patch.object(self.auth,"session_principal",side_effect=close_after_proof):
                    with self.assertRaisesRegex(DomainError,"SESSION_DENIED"):
                        portal.order_view(*args)

            def test_profile_name_and_revision_never_mix_concurrent_edits(self):
                from reg_system.portal.domain import Portal
                session,access=self.sessions[0]
                actor=self.auth.authenticate(access).actor_id
                profile=self.reg.connection.execute("SELECT id FROM attendees WHERE actor_id=?",(actor,)).fetchone()[0]
                portal=Portal(self.auth,clock=self.clock)
                args=(session.secret,access,session.client,self.scope,profile)
                original=portal.profile_view(*args)
                read=self.auth.read_profile

                def edit_after_read(*args,**kwargs):
                    observed=read(*args,**kwargs)
                    # Simulate one independently committed profile edit directly
                    # after the owning profile read has completed.
                    with LocalStore(StoreConfig(self.reg_root,"LFC-Reg-System","test")) as writer:
                        with writer.transaction() as db:
                            db.execute("UPDATE attendees SET display_name=? WHERE id=?",("Concurrent new name",profile))
                            db.execute("INSERT INTO profile_changes VALUES(?,?,?,?)",
                                       (profile,1,"display-name","2027-01-15T08:00:00.000Z"))
                    return observed

                with patch.object(self.auth,"read_profile",side_effect=edit_after_read):
                    snapshot=portal.profile_view(*args)
                self.assertEqual(snapshot,original)
                self.assertEqual((snapshot["display_name"],snapshot["revision"]),("Synthetic attendee",0))
                self.assertEqual(portal.change(*args,"Stale edit",snapshot["revision"])["status"],"revision-conflict")
                fresh=portal.profile_view(*args)
                self.assertEqual((fresh["display_name"],fresh["revision"]),("Concurrent new name",1))
                self.assertEqual(set(fresh),set(original))
                other,other_access=self.sessions[1]
                self.assertIsNone(portal.profile_view(other.secret,other_access,other.client,self.scope,profile))
                self.assertIsNone(portal.profile_view(session.secret,access,session.client,self.other,profile))
                self.assertEqual(set(read(*args)),{"id","display_name","retention_review_at"})

            def test_privacy_replay_reflects_review_without_claiming_fulfilment(self):
                from reg_system.desk.domain import Desk
                from reg_system.reporting.privacy import PrivacyReview
                reviewer_subject,reviewer_actor=new_id(),new_id()
                review_token=self.staff_issuer.issue(reviewer_subject,"reg.registration.manage").access
                review_grant=Grant(reviewer_actor,"staff",self.org,self.scope.event_id,
                                   "reg.registration.manage","allow",self.epoch+1000)
                desk=Desk(self.reg,self.staff_trust,self.staff_issuer,
                          CatalogStaffDirectory(self.staff_trust.issuer,reviewer_subject,reviewer_actor),
                          (review_grant,),clock=self.clock)
                review=PrivacyReview(desk)
                session,access=self.sessions[0]
                actor=self.auth.authenticate(access).actor_id
                profile=self.reg.connection.execute("SELECT id FROM attendees WHERE actor_id=?",(actor,)).fetchone()[0]
                _,other_access=self.sessions[1]
                other_actor=self.auth.authenticate(other_access).actor_id
                other_profile=self.reg.connection.execute("SELECT id FROM attendees WHERE actor_id=?",(other_actor,)).fetchone()[0]
                provider=PortalProvider(self.reg_root,self.attendee_trust,self.introspector,profile="test",clock=self.clock)
                with PortalServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        def submit(request,kind,index=0,resource=profile,scope=None):
                            s,t=self.sessions[index];scope=scope or self.scope
                            body={"session":s.secret,"client":s.client,"request_id":request,"kind":kind}
                            return client.request("POST",f"/attendee/v1/orgs/{scope.org_id}/events/{scope.event_id}/profiles/{resource}/privacy",
                                                  payload=body,authorization="Bearer "+t,timeout=3).value
                        for kind,decision in (("delete-review","retain-for-policy-review"),("export-review","refer-to-owner")):
                            req=new_id()
                            self.assertEqual(submit(req,kind)["status"],"pending")
                            self.assertEqual(submit(req,kind)["status"],"pending")
                            self.assertEqual(review.review(review_token,self.scope,req,decision),"reviewed")
                            before=self.reg.connection.execute("SELECT * FROM privacy_review_receipts WHERE request_id=?",(req,)).fetchone()
                            view=submit(req,kind)
                            self.assertEqual(view,{"status":"reviewed","status_label":"Privacy request reviewed; no export or deletion confirmed"})
                            self.assertEqual(submit(req,kind),view)
                            other_kind="export-review" if kind=="delete-review" else "delete-review"
                            self.assertEqual(submit(req,other_kind)["status"],"conflict")
                            self.assertEqual(submit(req,kind,index=1,resource=other_profile)["status"],"conflict")
                            with self.assertRaises(CommunicationError):submit(req,kind,index=1)
                            with self.assertRaises(CommunicationError):submit(req,kind,scope=self.other)
                            self.assertEqual(self.reg.connection.execute("SELECT * FROM privacy_review_receipts WHERE request_id=?",(req,)).fetchone(),before)
                    finally:server.shutdown();thread.join(3)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM privacy_requests WHERE state='reviewed'").fetchone()[0],2)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM privacy_review_receipts").fetchone()[0],2)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM attendees").fetchone()[0],2)

            def test_receipt_denies_inconsistent_owning_payment_without_mutation(self):
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                order=new_id();cart=self.cart(0,[self.reserve(0)])
                self.assertEqual(self.checkout(0,cart,order)["state"],"pending")
                signing=Ed25519PrivateKey.generate()
                rail=SyntheticRail(self.root/"integrity-rail",SecretValue(signing.private_bytes_raw()),profile="test")
                settlement=Settlement(self.reg,signing.public_key().public_bytes_raw(),profile="test")
                checkout=Checkout(self.reg,self.auth,settlement,rail,self.client,clock=self.clock)
                session,access=self.sessions[0]
                other_actor=self.auth.authenticate(self.sessions[1][1]).actor_id
                original_actor=self.auth.authenticate(access).actor_id
                provider=PortalProvider(self.reg_root,self.attendee_trust,self.introspector,profile="test",clock=self.clock)
                with PortalServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        def receipt():
                            return client.request("POST",f"/attendee/v1/orgs/{self.org}/events/{self.scope.event_id}/orders/{order}/view",payload={"session":session.secret,"client":session.client},authorization="Bearer "+access,timeout=3).value
                        def snapshot():
                            return tuple(self.reg.connection.execute("SELECT * FROM "+table+" ORDER BY 1").fetchall() for table in ("reg_orders","order_lines","payment_intents","settlement_events","ledger_postings"))
                        self.assertFalse(receipt()["receipt_available"])
                        # Fixture-only contradictory local state; the receipt path
                        # must not repair, settle or expose unsupported confirmation.
                        with self.reg.transaction() as db:
                            db.execute("UPDATE reg_orders SET state='confirmed' WHERE id=?",(order,))
                        before=snapshot()
                        with self.subTest(case="confirmed paid order without intent"):
                            with self.assertRaises(CommunicationError) as denied:receipt()
                            self.assertEqual(denied.exception.status,503)
                        self.assertEqual(snapshot(),before)
                        with self.reg.transaction() as db:
                            db.execute("UPDATE reg_orders SET state='pending' WHERE id=?",(order,))
                        self.assertEqual(checkout.pay(session.secret,access,session.client,self.scope,order,new_id())["state"],"captured")
                        self.assertTrue(receipt()["receipt_available"])
                        self.assertEqual(receipt()["captured_minor"],1001)
                        cases=(
                            ("wrong attendee","actor_id",other_actor,original_actor),
                            ("wrong payment total","total_minor",1002,1001),
                            ("partial capture claimed final","captured_minor",1000,1001),
                            ("refunded state without full refund","state","refunded","captured"),
                        )
                        for case,field,bad,good in cases:
                            with self.subTest(case=case):
                                with self.reg.transaction() as db:
                                    db.execute("UPDATE payment_intents SET "+field+"=? WHERE order_id=?",(bad,order))
                                before=snapshot()
                                with self.assertRaises(CommunicationError) as denied:receipt()
                                self.assertEqual(denied.exception.status,503)
                                self.assertEqual(snapshot(),before)
                                with self.reg.transaction() as db:
                                    db.execute("UPDATE payment_intents SET "+field+"=? WHERE order_id=?",(good,order))
                                self.assertEqual(receipt()["net_paid_minor"],1001)
                        # Positive path: the original two-party synthetic refund
                        # workflow remains unchanged, including both partial and full.
                        from lfc_foundation.identity import SubjectBinding
                        from reg_system.payments import Refunds
                        subjects=[new_id(),new_id()];actors=[new_id(),new_id()]
                        bindings=dict(zip(subjects,actors,strict=True))
                        trust=self.staff_trust
                        class Directory:
                            def resolve(self,issuer,subject):
                                return SubjectBinding(bindings[subject],"staff",True) if issuer==trust.issuer and subject in bindings else None
                        grants=tuple(Grant(actor,"staff",self.org,self.scope.event_id,action,"allow",self.epoch+1000) for actor in actors for action in ("reg.refund.request","reg.refund.execute"))
                        tokens=[self.staff_issuer.issue(subject,"reg.refund.request reg.refund.execute").access for subject in subjects]
                        refunds=Refunds(self.reg,trust,self.staff_issuer,Directory(),grants,settlement,rail,clock=self.clock)
                        payment_id=self.reg.connection.execute("SELECT id FROM payment_intents WHERE order_id=?",(order,)).fetchone()[0]
                        for amount,expected_refunded,expected_state in ((400,400,"captured"),(601,1001,"refunded")):
                            request=new_id()
                            self.assertEqual(refunds.request(tokens[0],self.scope,payment_id,request,amount),"requested")
                            self.assertEqual(refunds.approve(tokens[1],self.scope,request),"approved")
                            self.assertEqual(refunds.execute(tokens[0],self.scope,request),"settled")
                            observed=receipt()
                            self.assertTrue(observed["receipt_available"])
                            self.assertEqual((observed["payment_status"],observed["captured_minor"],observed["refunded_minor"],observed["net_paid_minor"]),(expected_state,1001,expected_refunded,1001-expected_refunded))
                        self.assertTrue(settlement.reconcile(rail.events())["reconciled"])
                        self.assertEqual(self.reg.connection.execute("PRAGMA foreign_key_check").fetchall(),[])
                    finally:server.shutdown();thread.join(3)

            def test_actual_verified_tls_portal_self_scope_and_privacy(self):
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                free=new_id();self.admin.tier(self.admin_token,self.scope,free,self.pool,"Free",0,
                    "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee")
                hold=self.reserve(0,free);cart=self.cart(0,[hold]);order=new_id()
                self.assertEqual(self.checkout(0,cart,order)["state"],"confirmed")
                paid_hold=self.reserve(0);paid_cart=self.cart(0,[paid_hold]);paid_order=new_id()
                self.assertEqual(self.checkout(0,paid_cart,paid_order)["state"],"pending")
                signing=Ed25519PrivateKey.generate();rail=SyntheticRail(self.root/"rail",SecretValue(signing.private_bytes_raw()),profile="test")
                settlement=Settlement(self.reg,signing.public_key().public_bytes_raw(),profile="test")
                checkout=Checkout(self.reg,self.auth,settlement,rail,self.client,clock=self.clock)
                session,access=self.sessions[0]
                actor=self.auth.authenticate(access).actor_id
                profile=self.reg.connection.execute("SELECT id FROM attendees WHERE actor_id=?",(actor,)).fetchone()[0]
                provider=PortalProvider(self.reg_root,self.attendee_trust,self.introspector,profile="test",clock=self.clock)
                with PortalServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        def call(category,resource,action,extra=None,index=0,scope=None):
                            s,t=self.sessions[index];scope=scope or self.scope
                            body={"session":s.secret,"client":s.client}
                            body.update(extra or {})
                            return client.request("POST",f"/attendee/v1/orgs/{scope.org_id}/events/{scope.event_id}/{category}/{resource}/{action}",payload=body,authorization="Bearer "+t,timeout=3).value
                        receipt=call("orders",order,"view")
                        self.assertTrue(receipt["receipt_available"])
                        self.assertEqual(receipt["status_label"],"Registration confirmed")
                        self.assertEqual(receipt["payment_status"],"not-required")
                        self.assertEqual(receipt["total_minor"],0)
                        self.assertNotIn("actor_id",receipt)
                        self.assertEqual(receipt["items"][0]["label"],"Free")
                        pending=call("orders",paid_order,"view")
                        self.assertEqual(pending["payment_status"],"pending");self.assertFalse(pending["receipt_available"])
                        self.assertEqual(checkout.pay(session.secret,access,session.client,self.scope,paid_order,new_id())["state"],"captured")
                        paid=call("orders",paid_order,"view")
                        self.assertTrue(paid["receipt_available"]);self.assertEqual(paid["captured_minor"],1001)
                        self.assertEqual(paid["net_paid_minor"],1001)
                        with self.assertRaises(CommunicationError) as denied:call("orders",order,"view",index=1)
                        self.assertEqual(denied.exception.status,404)
                        with self.assertRaises(CommunicationError):call("orders",order,"view",scope=self.other)
                        self.assertEqual(call("profiles",profile,"view")["revision"],0)
                        self.assertEqual(call("profiles",profile,"change",{"display_name":"Synthetic new name","expected_revision":0})["status"],"updated")
                        self.assertEqual(call("profiles",profile,"change",{"display_name":"Stale","expected_revision":0})["status"],"revision-conflict")
                        self.assertEqual(call("profiles",profile,"view")["display_name"],"Synthetic new name")
                        self.assertEqual(call("profiles",profile,"consent",{"purpose":"optional-updates","policy_version":"fixture-v1","state":"granted","expected_revision":0})["status"],"recorded")
                        request=new_id()
                        self.assertEqual(call("profiles",profile,"privacy",{"request_id":request,"kind":"delete-review"})["status"],"pending")
                        self.assertEqual(call("profiles",profile,"privacy",{"request_id":request,"kind":"delete-review"})["status"],"pending")
                        with self.assertRaises(CommunicationError):call("profiles",profile,"view",index=1)
                        self.assertEqual(call("orders",order,"cancel")["status"],"confirmed")
                    finally:server.shutdown();thread.join(3)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM privacy_requests").fetchone()[0],1)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM attendees").fetchone()[0],2)

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PortalTests))
        sys.path.remove(str(staff))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
