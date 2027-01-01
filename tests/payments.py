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
        from reg_system.payments import SyntheticRail,Settlement,Checkout,Refunds
        from reg_system.payments.events import SignedEvent,sign
        from lfc_foundation.identity import SubjectBinding
        from lfc_foundation.values import decode_canonical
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

        class PaymentTests(unittest.TestCase):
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

            def prepare_payment(self,index=0):
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                hold=self.reserve(index);cart=self.cart(index,[hold]);order=new_id()
                self.assertEqual(self.checkout(index,cart,order)["state"],"pending")
                private=Ed25519PrivateKey.generate()
                self.key=SecretValue(private.private_bytes_raw());self.public=private.public_key().public_bytes_raw()
                self.rail=SyntheticRail(self.root/"rail",self.key,profile="test")
                self.settle=Settlement(self.reg,self.public,profile="test")
                self.pay=Checkout(self.reg,self.auth,self.settle,self.rail,self.client,clock=self.clock)
                return order,new_id()

            def pay_order(self,order,payment,*,fault="approve",index=0):
                s,t=self.sessions[index]
                return self.pay.pay(s.secret,t,s.client,self.scope,order,payment,fault=fault)

            def test_minimized_owner_summary_signed_reconciliation(self):
                import ssl,urllib.request,urllib.error,json
                from lfc_foundation.permissions import OwnerSummaryAuthority
                from reg_system.summary import OwnerSummaryProvider,OwnerSummaryServer
                order,payment=self.prepare_payment()
                self.assertEqual(self.pay_order(order,payment)["state"],"captured")
                subject,actor=new_id(),new_id()
                trust=TrustPolicy("https://summary.synthetic.invalid","lfc-reg-owner-summary-api","service")
                issuer=SyntheticAuthority(Config(profile="test"),trust,clock=self.clock)
                token=issuer.issue(subject,"reg.owner-summary.read").access
                permission=Grant(actor,"service",self.org,self.scope.event_id,"reg.owner-summary.read","allow",self.epoch+120)
                authority=OwnerSummaryAuthority(Config(profile="test"),"LFC-Reg-System",trust,issuer,
                    ServiceDirectory(trust.issuer,subject,actor),(permission,),clock=self.clock)
                provider=OwnerSummaryProvider(self.reg_root,authority,self.rail,self.public,profile="test")
                cert,key=self.root/"cert.pem",self.root/"key.pem"
                with OwnerSummaryServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                        def call(event=self.scope.event_id,proof=token,method="GET"):
                            url=f"https://127.0.0.1:{server.server_port}/internal/owner-summary/v1/orgs/{self.org}/events/{event}"
                            try:
                                with opener.open(urllib.request.Request(url,headers={"Authorization":"Bearer "+proof},method=method),timeout=3) as r:return r.status,json.load(r)
                            except urllib.error.HTTPError as e:return e.code,json.load(e)
                        code,row=call();self.assertEqual(code,200,row);self.assertEqual(row["attendee_count"],2);self.assertEqual(row["confirmed_orders"],1)
                        self.assertEqual(row["finance"]["captured_minor"],1001);self.assertTrue(row["finance"]["reconciled"]);self.assertTrue(row["synthetic_only"])
                        self.assertNotIn(order,json.dumps(row));self.assertNotIn(payment,json.dumps(row));self.assertNotIn("Synthetic attendee",json.dumps(row))
                        self.assertEqual(call(self.other.event_id)[0],403);self.assertEqual(call(proof=self.admin_token)[0],403);self.assertEqual(call(method="POST")[0],405)
                        # The signed payment and balanced postings alone do not
                        # prove that the owning order agrees with settlement.
                        with self.reg.transaction() as db:
                            db.execute("UPDATE reg_orders SET state='cancelled' WHERE id=?",(order,))
                        code,row=call();self.assertEqual(code,200)
                        with self.subTest("captured payment on cancelled order"):
                            self.assertFalse(row["finance"]["reconciled"]);self.assertEqual(row["finance"]["mismatch_count"],1)
                        with self.reg.transaction() as db:
                            db.execute("UPDATE reg_orders SET state='confirmed',fee_minor=fee_minor+1,total_minor=total_minor+1 WHERE id=?",(order,))
                        code,row=call();self.assertEqual(code,200)
                        with self.subTest("signed capture differs from owning total"):
                            self.assertFalse(row["finance"]["reconciled"]);self.assertEqual(row["finance"]["mismatch_count"],1)
                        with self.reg.transaction() as db:
                            db.execute("UPDATE reg_orders SET fee_minor=fee_minor-1,total_minor=total_minor-1 WHERE id=?",(order,))
                            original=db.execute("SELECT actor_id FROM reg_orders WHERE id=?",(order,)).fetchone()[0]
                            other=db.execute("SELECT actor_id FROM attendee_accounts WHERE actor_id!=?",(original,)).fetchone()[0]
                            db.execute("UPDATE reg_orders SET actor_id=? WHERE id=?",(other,order))
                        code,row=call();self.assertEqual(code,200)
                        with self.subTest("owning order actor differs from payment"):
                            self.assertFalse(row["finance"]["reconciled"]);self.assertEqual(row["finance"]["mismatch_count"],1)
                        with self.reg.transaction() as db:
                            db.execute("UPDATE reg_orders SET actor_id=? WHERE id=?",(original,order))
                        code,row=call();self.assertEqual(code,200);self.assertTrue(row["finance"]["reconciled"])
                        # An order with no payment row can't be found by walking
                        # the settlement ledger. A legitimate free confirmation
                        # and an ordinary unpaid pending order are not mismatches.
                        pending_order=new_id()
                        self.assertEqual(self.checkout(1,self.cart(1,[self.reserve(1)]),pending_order)["state"],"pending")
                        free_tier=new_id()
                        self.assertEqual(self.admin.tier(self.admin_token,self.scope,free_tier,self.pool,"Synthetic free tier",0,
                            "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee"),"created")
                        free_order=new_id()
                        self.assertEqual(self.checkout(1,self.cart(1,[self.reserve(1,free_tier)]),free_order)["state"],"confirmed")
                        code,row=call();self.assertEqual(code,200)
                        self.assertEqual((row["confirmed_orders"],row["pending_orders"]),(2,1))
                        self.assertTrue(row["finance"]["reconciled"]);self.assertEqual(row["finance"]["mismatch_count"],0)
                        with self.reg.transaction() as db:
                            db.execute("UPDATE reg_orders SET state='confirmed' WHERE id=?",(pending_order,))
                        code,row=call();self.assertEqual(code,200);self.assertEqual(row["confirmed_orders"],3)
                        with self.subTest("positive-cost confirmation missing payment intent"):
                            self.assertFalse(row["finance"]["reconciled"]);self.assertEqual(row["finance"]["mismatch_count"],1)
                        self.assertEqual(row["finance"]["payment_count"],1)
                        self.assertEqual(row["finance"]["captured_minor"],1001)
                        self.assertNotIn(pending_order,json.dumps(row));self.assertNotIn(free_order,json.dumps(row))
                        with self.reg.transaction() as db:
                            db.execute("UPDATE reg_orders SET state='pending' WHERE id=?",(pending_order,))
                        code,row=call();self.assertEqual(code,200);self.assertTrue(row["finance"]["reconciled"])
                        # Deliberately perturb the synthetic ledger to show mismatch, not a false green.
                        with self.reg.transaction() as db:db.execute("UPDATE ledger_postings SET amount_minor=amount_minor+1 WHERE account='synthetic_sales'")
                        code,row=call();self.assertEqual(code,200);self.assertFalse(row["finance"]["reconciled"]);self.assertGreater(row["finance"]["mismatch_count"],0)
                        self.epoch+=120;self.assertEqual(call()[0],403)
                    finally:server.shutdown();thread.join(3)
                records=[json.loads(r[0]) for r in self.reg.connection.execute("SELECT payload FROM lfc_audit_v1")]
                self.assertEqual(sum(r["action"]=="reg.owner-summary.read" for r in records),9)

            def test_owner_summary_pending_orders_follow_owning_deadline(self):
                import ssl,urllib.request,urllib.error
                from lfc_foundation.permissions import OwnerSummaryAuthority
                from reg_system.summary import OwnerSummaryProvider,OwnerSummaryServer
                processing,payment=self.prepare_payment()
                self.assertEqual(self.pay_order(processing,payment,fault="before")["state"],"pending")
                unpaid=new_id()
                self.assertEqual(self.checkout(1,self.cart(1,[self.reserve(1)]),unpaid)["state"],"pending")
                subject,actor=new_id(),new_id()
                trust=TrustPolicy("https://summary.synthetic.invalid","lfc-reg-owner-summary-api","service")
                issuer=SyntheticAuthority(Config(profile="test"),trust,clock=self.clock)
                token=issuer.issue(subject,"reg.owner-summary.read").access
                authority=OwnerSummaryAuthority(Config(profile="test"),"LFC-Reg-System",trust,issuer,
                    ServiceDirectory(trust.issuer,subject,actor),
                    (Grant(actor,"service",self.org,self.scope.event_id,"reg.owner-summary.read","allow",self.epoch+600),),
                    clock=self.clock)
                provider=OwnerSummaryProvider(self.reg_root,authority,self.rail,self.public,profile="test")
                cert,key=self.root/"cert.pem",self.root/"key.pem"
                with OwnerSummaryServer(provider,TlsServerPolicy(cert,key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                        url=f"https://127.0.0.1:{server.server_port}/internal/owner-summary/v1/orgs/{self.org}/events/{self.scope.event_id}"
                        def observe():
                            with opener.open(urllib.request.Request(url,headers={"Authorization":"Bearer "+token}),timeout=3) as response:
                                self.assertEqual(response.status,200)
                                return json.load(response)
                        self.epoch+=299
                        before=observe()
                        self.assertEqual(before["pending_orders"],2)
                        self.assertEqual(before["finance"]["pending_count"],1)
                        self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],1)
                        self.epoch+=1
                        for index,subject in enumerate(self.subjects):
                            access=self.attendee_issuer.issue(subject,"reg.attendee.read-self reg.order.read-self").access
                            self.sessions[index]=(self.auth.open_session(access,"website-attendee"),access)
                        states=[]
                        for session,access in self.sessions:
                            rows=self.orders.history(session.secret,access,session.client,self.scope)["orders"]
                            states.extend(row["state"] for row in rows)
                        self.assertCountEqual(states,["pending","expired"])
                        self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],2)
                        after=observe()
                        self.assertEqual(after["finance"]["pending_count"],1)
                        self.assertFalse(after["finance"]["reconciled"])
                        self.assertEqual(after["finance"]["mismatch_count"],0)
                        self.assertEqual(after["pending_orders"],1)
                        # Expiry is an observation, not a read-triggered rewrite.
                        self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM reg_orders WHERE state='pending'").fetchone()[0],2)
                        self.assertEqual(self.rail.events(),())
                        self.assertNotIn(processing,json.dumps(after));self.assertNotIn(unpaid,json.dumps(after))
                    finally:server.shutdown();thread.join(3)

            def test_unknown_capture_durable_retry_and_reconciliation(self):
                order,payment=self.prepare_payment()
                self.assertEqual(self.pay_order(order,payment,fault="after")["state"],"pending")
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM ledger_postings").fetchone()[0],0)
                self.assertEqual(self.settle.reconcile(self.rail.events())["unexpected"],1)
                self.epoch+=301
                self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],2)
                access=self.attendee_issuer.issue(self.subjects[0],"reg.attendee.read-self reg.order.read-self").access
                self.sessions[0]=(self.auth.open_session(access,"website-attendee"),access)
                # No provider state loss: reconstruct persistent simulation adapter with same trusted test key.
                self.rail=SyntheticRail(self.root/"rail",self.key,profile="test")
                self.pay=Checkout(self.reg,self.auth,self.settle,self.rail,self.client,clock=self.clock)
                self.assertEqual(self.pay_order(order,payment)["state"],"captured")
                self.assertEqual(self.pay_order(order,payment)["state"],"captured")
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM settlement_events").fetchone()[0],1)
                self.assertEqual(self.reg.connection.execute("SELECT sum(amount_minor) FROM ledger_postings").fetchone()[0],0)
                self.assertTrue(self.settle.reconcile(self.rail.events())["reconciled"])
                signed=self.rail.events()[0]
                with self.assertRaises(DomainError):self.settle.ingest(SignedEvent(signed.body,bytes(64)))
                self.assertEqual(self.settle.ingest(signed),"replayed")

            def _near_order_deadline(self):
                self.epoch+=299
                access=self.attendee_issuer.issue(self.subjects[0],"reg.attendee.read-self reg.order.read-self").access
                self.sessions[0]=(self.auth.open_session(access,"website-attendee"),access)

            def _delayed_reference(self,scope,client,now):
                # The original exact Staff TLS read succeeds; only its
                # duration is simulated. The session remains live.
                result=self._original_refresh(scope,client,now)
                self.epoch+=1
                return result

            def test_new_capture_at_deadline_after_staff_reference(self):
                order,payment=self.prepare_payment()
                self._near_order_deadline()
                self._original_refresh=self.pay.repo.refresh_event
                self.pay.repo.refresh_event=self._delayed_reference
                self.assertEqual(self.pay_order(order,payment),{"state":"unavailable"})
                self.assertEqual(self.rail.events(),())
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM payment_intents").fetchone()[0],0)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM ledger_postings").fetchone()[0],0)
                self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],3)

            def test_pending_capture_at_deadline_after_staff_reference(self):
                order,payment=self.prepare_payment()
                self.assertEqual(self.pay_order(order,payment,fault="before")["state"],"pending")
                self._near_order_deadline()
                self._original_refresh=self.pay.repo.refresh_event
                self.pay.repo.refresh_event=self._delayed_reference
                self.assertEqual(self.pay_order(order,payment),{"state":"pending","payment_id":payment})
                self.assertEqual(self.rail.events(),())
                self.assertEqual(self.reg.connection.execute("SELECT state FROM payment_intents").fetchone()[0],"pending")
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM ledger_postings").fetchone()[0],0)
                self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],2)

            def test_local_closure_after_reference_observation(self):
                order,payment=self.prepare_payment()
                refresh=self.pay.repo.refresh_event
                observed=self.pay.repo.event
                from contextlib import contextmanager
                original_transaction=self.reg.transaction
                # Inject immediately before the owning capture transaction,
                # after the published reference observation has returned.
                armed=[False]
                def refreshed(scope,client,now):
                    result=refresh(scope,client,now)
                    armed[0]=True
                    return result
                @contextmanager
                def transaction():
                    if armed[0]:
                        armed[0]=False
                        with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as store:
                            self.assertEqual(StaffRepository(store).transition(StaffScope(self.org,self.scope.event_id),1,"closed"),"updated")
                        self.assertEqual(refresh(self.scope,self.client,"2027-01-15T08:00:01.000Z"),"refreshed")
                        self.assertEqual(observed(self.scope)["state"],"closed")
                    with original_transaction() as db:yield db
                self.pay.repo.refresh_event=refreshed
                self.reg.transaction=transaction
                self.assertEqual(self.pay_order(order,payment),{"state":"unavailable"})
                self.assertEqual(self.rail.events(),())
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM payment_intents").fetchone()[0],0)

            def test_unknown_before_expiry_does_not_create_late_capture(self):
                order,payment=self.prepare_payment()
                self.assertEqual(self.pay_order(order,payment,fault="before")["state"],"pending")
                self.assertEqual(self.rail.events(),())
                self.epoch+=301
                access=self.attendee_issuer.issue(self.subjects[0],"reg.attendee.read-self reg.order.read-self").access
                self.sessions[0]=(self.auth.open_session(access,"website-attendee"),access)
                self.assertEqual(self.pay_order(order,payment)["state"],"pending")
                self.assertEqual(self.rail.events(),())
                self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],2)

            def test_decline_no_ledger_and_capacity_released(self):
                order,payment=self.prepare_payment()
                self.assertEqual(self.pay_order(order,payment,fault="decline")["state"],"declined")
                self.assertEqual(self.reg.connection.execute("SELECT state FROM reg_orders WHERE id=?",(order,)).fetchone()[0],"cancelled")
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM ledger_postings").fetchone()[0],0)
                self.assertEqual(self.sales.public_catalog(self.scope)[0]["remaining"],3)
                self.assertTrue(self.settle.reconcile(self.rail.events())["reconciled"])

            def test_refund_request_receipt_tracks_owning_state_without_new_mutation(self):
                order,payment=self.prepare_payment()
                self.assertEqual(self.pay_order(order,payment)["state"],"captured")
                subjects=[new_id(),new_id()];actors=[new_id(),new_id()]
                directory_map=dict(zip(subjects,actors,strict=True))
                trust=self.staff_trust
                class Directory:
                    def resolve(self,issuer,subject):
                        return SubjectBinding(directory_map[subject],"staff",True) if issuer==trust.issuer and subject in directory_map else None
                grants=tuple(Grant(actor,"staff",self.org,self.scope.event_id,action,"allow",self.epoch+1000)
                             for actor in actors for action in ("reg.refund.request","reg.refund.execute"))
                tokens=[self.staff_issuer.issue(subject,"reg.refund.request reg.refund.execute").access for subject in subjects]
                refunds=Refunds(self.reg,trust,self.staff_issuer,Directory(),grants,self.settle,self.rail,clock=self.clock)
                request=new_id()
                def replay(index=0,scope=self.scope,rid=request,amount=1001):
                    return refunds.request(tokens[index],scope,payment,rid,amount)
                def snapshot():
                    return (self.reg.connection.execute("SELECT * FROM refund_requests ORDER BY id").fetchall(),
                            self.reg.connection.execute("SELECT * FROM ledger_postings ORDER BY event_id,account").fetchall(),
                            self.reg.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone(),
                            len(self.rail.events()))
                def check_receipt(expected):
                    before=snapshot()
                    self.assertEqual(replay(),expected)
                    self.assertEqual(snapshot(),before)
                self.assertEqual(replay(),"requested")
                with self.subTest(stage="requested"):check_receipt("requested")
                before=snapshot()
                self.assertEqual(replay(index=1),"unavailable")
                self.assertEqual(snapshot(),before)
                self.assertEqual(refunds.approve(tokens[0],self.scope,request),"denied")
                self.assertEqual(refunds.approve(tokens[1],self.scope,request),"approved")
                with self.subTest(stage="approved"):check_receipt("approved")
                self.assertEqual(refunds.execute(tokens[0],self.scope,request,fault="after"),"submitted")
                with self.subTest(stage="submitted"):check_receipt("submitted")
                self.assertEqual(refunds.execute(tokens[0],self.scope,request),"settled")
                with self.subTest(stage="fully settled"):check_receipt("settled")
                with self.subTest(stage="closed balance new request"):
                    before=snapshot()
                    self.assertEqual(replay(rid=new_id(),amount=1),"unavailable")
                    self.assertEqual(replay(index=1),"unavailable")
                    self.assertEqual(replay(amount=1000),"conflict")
                    with self.assertRaises(DomainError):replay(scope=self.other)
                    self.assertEqual(snapshot(),before)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM refund_requests").fetchone()[0],1)
                self.assertEqual(self.reg.connection.execute("SELECT captured_minor,refunded_minor,state FROM payment_intents WHERE id=?",(payment,)).fetchone(),(1001,1001,"refunded"))
                self.assertEqual(len(self.rail.events()),2)
                self.assertTrue(self.settle.reconcile(self.rail.events())["reconciled"])
                before=snapshot()
                self.epoch+=1000
                with self.assertRaises(DomainError):replay()
                self.assertEqual(snapshot(),before)

            def test_two_party_partial_refunds_out_of_order_and_replay(self):
                order,payment=self.prepare_payment()
                self.assertEqual(self.pay_order(order,payment)["state"],"captured")
                fake=decode_canonical(self.rail.events()[0].body)
                fake.update(id=new_id(),request_id=new_id(),sequence=3,kind="refund",amount_minor=1)
                self.assertEqual(self.settle.ingest(sign(fake,self.key)),"sequence-conflict")
                subjects=[new_id(),new_id()];actors=[new_id(),new_id()]
                directory_map=dict(zip(subjects,actors,strict=True))
                trust=self.staff_trust
                class Directory:
                    def resolve(self,issuer,subject):
                        return SubjectBinding(directory_map[subject],"staff",True) if issuer==trust.issuer and subject in directory_map else None
                grants=tuple(Grant(actor,"staff",self.org,self.scope.event_id,action,"allow",self.epoch+1000) for actor in actors for action in ("reg.refund.request","reg.refund.execute"))
                tokens=[self.staff_issuer.issue(subject,"reg.refund.request reg.refund.execute").access for subject in subjects]
                refunds=Refunds(self.reg,trust,self.staff_issuer,Directory(),grants,self.settle,self.rail,clock=self.clock)
                first=new_id();second=new_id()
                self.assertEqual(refunds.request(tokens[0],self.scope,payment,first,400),"requested")
                self.assertEqual(refunds.approve(tokens[0],self.scope,first),"denied")
                self.assertEqual(refunds.approve(tokens[1],self.scope,first),"approved")
                self.assertEqual(refunds.execute(tokens[0],self.scope,first,fault="after"),"submitted")
                self.assertEqual(refunds.request(tokens[0],self.scope,payment,second,601),"requested")
                self.assertEqual(refunds.approve(tokens[1],self.scope,second),"approved")
                self.assertEqual(refunds.execute(tokens[0],self.scope,second),"pending-other")
                self.assertEqual(refunds.execute(tokens[0],self.scope,first),"settled")
                self.assertEqual(refunds.execute(tokens[0],self.scope,first),"settled")
                self.assertEqual(refunds.execute(tokens[0],self.scope,second),"settled")
                row=self.reg.connection.execute("SELECT captured_minor,refunded_minor,state FROM payment_intents WHERE id=?",(payment,)).fetchone()
                self.assertEqual(row,(1001,1001,"refunded"))
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM ledger_postings").fetchone()[0],6)
                self.assertTrue(self.settle.reconcile(self.rail.events())["reconciled"])

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(PaymentTests))
        sys.path.remove(str(staff))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
