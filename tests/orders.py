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
        from reg_system.orders import Orders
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

        class OrderTests(unittest.TestCase):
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

            def test_exact_price_snapshot_replay_and_self_read(self):
                self.assertEqual(self.admin.fee_policy(self.admin_token,self.scope,1,100,25),"created")
                hold=self.reserve(0);cart=self.cart(0,[hold]);order=new_id()
                result=self.checkout(0,cart,order)
                self.assertEqual(result["subtotal_minor"],1001)
                self.assertEqual(result["tax_minor"],10);self.assertEqual(result["fee_minor"],25)
                self.assertEqual(result["total_minor"],1036);self.assertEqual(result["state"],"pending")
                self.assertEqual(self.checkout(0,cart,order),result)
                self.assertEqual(self.checkout(0,cart,new_id())["state"],"cart-unavailable")
                session,access=self.sessions[1]
                self.assertIsNone(self.orders.read(session.secret,access,session.client,self.scope,order))
                self.assertEqual(self.admin.fee_policy(self.admin_token,self.scope,2,500,90),"created")
                session,access=self.sessions[0]
                self.assertEqual(self.orders.read(session.secret,access,session.client,self.scope,order),result)
                self.assertEqual(self.sales.reserve(session.secret,access,session.client,self.scope,hold,self.tier,1)["status"],"converted")
                self.assertEqual(self.orders.cancel_pending(session.secret,access,session.client,self.scope,order),"cancelled")

            def test_checkout_and_reservation_replay_after_owning_staff_closure(self):
                self.assertEqual(self.admin.fee_policy(self.admin_token,self.scope,1,0,0),"created")
                hold=self.reserve(0);cart=self.cart(0,[hold]);order=new_id()
                first=self.checkout(0,cart,order)
                self.assertEqual(first["state"],"pending")
                other_hold=self.reserve(1);other_cart=self.cart(1,[other_hold])
                with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as staff_store:
                    repo=StaffRepository(staff_store)
                    self.assertEqual(repo.transition(StaffScope(self.org,self.scope.event_id),1,"closed"),"updated")
                def counts():
                    return tuple(self.reg.connection.execute("SELECT count(*) FROM "+table).fetchone()[0]
                                 for table in ("ticket_holds","reg_orders","order_lines"))
                before=counts()
                # Exact acknowledgement remains available, while a fresh
                # Staff reference over real TLS closes new checkout and sales.
                self.assertEqual(self.checkout(0,cart,order),first)
                self.assertEqual(self.checkout(1,other_cart,new_id())["state"],"event-unavailable")
                self.assertEqual(self.repo.event(self.scope)["state"],"closed")
                session,access=self.sessions[0]
                self.assertEqual(self.sales.reserve(session.secret,access,session.client,self.scope,hold,self.tier,1)["status"],"converted")
                self.assertEqual(self.sales.reserve(session.secret,access,session.client,self.scope,new_id(),self.tier,1)["status"],"ineligible")
                self.assertEqual(self.sales.public_catalog(self.scope),[])
                self.assertEqual(counts(),before)
                self.assertEqual(self.orders.cancel_pending(session.secret,access,session.client,self.scope,order),"cancelled")
                self.assertEqual(self.checkout(0,cart,order),dict(first,state="cancelled"))
                self.assertEqual(counts(),before)

            def test_checkout_replay_requires_current_local_session(self):
                from unittest.mock import patch
                self.assertEqual(self.admin.fee_policy(self.admin_token,self.scope,1,0,0),"created")
                hold=self.reserve(0);cart=self.cart(0,[hold]);order=new_id()
                first=self.checkout(0,cart,order)
                self.assertEqual(first["state"],"pending")
                session,access=self.sessions[0]
                original=self.auth.session_principal
                def interleave(*args):
                    principal=original(*args)
                    with LocalStore(StoreConfig(self.reg_root,"LFC-Reg-System","test")) as store:
                        authority=AttendeeAuthority(store,self.attendee_trust,self.introspector,clock=self.clock)
                        authority.close_session(session.secret,access,session.client)
                    return principal
                with patch.object(self.auth,"session_principal",side_effect=interleave):
                    with self.assertRaisesRegex(DomainError,"SESSION_DENIED"):
                        self.checkout(0,cart,order)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM reg_orders").fetchone()[0],1)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM order_lines").fetchone()[0],1)

            def test_checkout_replay_current_state_without_reference_refresh(self):
                from unittest.mock import patch
                self.assertEqual(self.admin.fee_policy(self.admin_token,self.scope,1,0,0),"created")
                hold=self.reserve(0);cart=self.cart(0,[hold]);order=new_id()
                first=self.checkout(0,cart,order)
                self.assertEqual(first["state"],"pending")
                self.assertEqual(self.checkout(1,cart,order),{"state":"conflict"})
                session,access=self.sessions[0]
                self.assertEqual(self.orders.cancel_pending(session.secret,access,session.client,self.scope,order),"cancelled")
                with patch.object(self.orders.repo,"refresh_event",side_effect=AssertionError("unexpected Staff refresh")):
                    self.assertEqual(self.checkout(0,cart,order),dict(first,state="cancelled"))
                    self.assertEqual(self.checkout(0,new_id(),order),{"state":"conflict"})
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM reg_orders").fetchone()[0],1)
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM order_lines").fetchone()[0],1)

            def test_free_order_capacity_retained_after_hold_expiry(self):
                self.assertEqual(self.admin.fee_policy(self.admin_token,self.scope,1,0,0),"created")
                free=new_id()
                self.assertEqual(self.admin.tier(self.admin_token,self.scope,free,self.pool,"Free",0,"2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee"),"created")
                holds=[self.reserve(0,free),self.reserve(0,free)]
                cart=self.cart(0,holds);order=new_id()
                result=self.checkout(0,cart,order)
                self.assertEqual(result["state"],"confirmed");self.assertEqual(result["total_minor"],0)
                self.epoch+=301
                catalog=self.sales.public_catalog(self.scope)
                self.assertTrue(all(t["remaining"]==1 for t in catalog))
                for i,subject in enumerate(self.subjects):
                    access=self.attendee_issuer.issue(subject,"reg.attendee.read-self reg.order.read-self").access
                    self.sessions[i]=(self.auth.open_session(access,"website-attendee"),access)
                session,access=self.sessions[0]
                self.assertEqual(self.orders.cancel_pending(session.secret,access,session.client,self.scope,order),"confirmed")
                self.assertEqual(self.orders.read(session.secret,access,session.client,self.scope,order)["state"],"confirmed")

            def test_checkout_rechecks_expiry_after_actual_reference(self):
                from unittest.mock import patch
                self.assertEqual(self.admin.fee_policy(self.admin_token,self.scope,1,0,0),"created")
                free=new_id()
                self.assertEqual(self.admin.tier(self.admin_token,self.scope,free,self.pool,"Free",0,
                    "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z","verified-attendee"),"created")
                hold=self.reserve(0,free);cart=self.cart(0,[hold]);order=new_id()
                self.epoch+=299
                access=self.attendee_issuer.issue(self.subjects[0],"reg.attendee.read-self reg.order.read-self").access
                self.sessions[0]=(self.auth.open_session(access,"website-attendee"),access)
                real_reference=self.client.reference
                def delayed_reference(scope):
                    value=real_reference(scope)
                    self.epoch+=1
                    return value
                with patch.object(self.client,"reference",side_effect=delayed_reference):
                    result=self.checkout(0,cart,order)
                self.assertEqual(result,{"state":"hold-unavailable"})
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM reg_orders WHERE id=?",(order,)).fetchone()[0],0)
                self.assertEqual(self.reg.connection.execute("SELECT state FROM carts WHERE id=?",(cart,)).fetchone()[0],"open")
                self.assertTrue(all(t["remaining"]==3 for t in self.sales.public_catalog(self.scope)))

            def test_reservation_rechecks_sale_end_after_actual_reference(self):
                from datetime import datetime,timezone
                from unittest.mock import patch
                from lfc_foundation.values import format_timestamp
                end=format_timestamp(datetime.fromtimestamp(self.epoch+1,tz=timezone.utc))
                tier=new_id()
                self.assertEqual(self.admin.tier(self.admin_token,self.scope,tier,self.pool,"Ending sale",0,
                    "2027-01-01T00:00:00.000Z",end,"verified-attendee"),"created")
                session,access=self.sessions[0];hold=new_id()
                real_reference=self.client.reference
                def delayed_reference(scope):
                    value=real_reference(scope)
                    self.epoch+=1
                    return value
                with patch.object(self.client,"reference",side_effect=delayed_reference):
                    result=self.sales.reserve(session.secret,access,session.client,self.scope,hold,tier,1)
                self.assertEqual(result,{"status":"not-for-sale"})
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM ticket_holds WHERE id=?",(hold,)).fetchone()[0],0)

            def test_checkout_just_before_expiry_and_exact_replay(self):
                self.assertEqual(self.admin.fee_policy(self.admin_token,self.scope,1,0,0),"created")
                hold=self.reserve(0);cart=self.cart(0,[hold]);order=new_id()
                self.epoch+=299
                access=self.attendee_issuer.issue(self.subjects[0],"reg.attendee.read-self reg.order.read-self").access
                self.sessions[0]=(self.auth.open_session(access,"website-attendee"),access)
                result=self.checkout(0,cart,order)
                self.assertEqual(result["state"],"pending")
                self.assertEqual(self.checkout(0,cart,order),result)
                self.epoch+=1
                self.assertEqual(self.checkout(0,cart,order)["state"],"expired")
                self.assertEqual(self.reg.connection.execute("SELECT count(*) FROM reg_orders WHERE id=?",(order,)).fetchone()[0],1)

            def test_removed_cart_line_receipt_after_checkout_and_closure(self):
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                removed,kept=self.reserve(0),self.reserve(0)
                cart=self.cart(0,[removed,kept]);order=new_id()
                session,access=self.sessions[0]
                def remove(cart_id,hold_id,scope=self.scope):
                    return self.orders.remove(session.secret,access,session.client,scope,cart_id,hold_id)
                self.assertEqual(remove(cart,removed),"removed")
                record=self.checkout(0,cart,order)
                self.assertEqual(record["state"],"pending")
                unrelated=self.cart(0,[])
                with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as staff_store:
                    self.assertEqual(StaffRepository(staff_store).transition(StaffScope(self.org,self.scope.event_id),1,"closed"),"updated")
                def facts():
                    return [self.reg.connection.execute("SELECT * FROM "+table+" ORDER BY rowid").fetchall()
                            for table in ("cart_items","ticket_holds","carts","order_lines","reg_orders")]
                before=facts()
                self.assertEqual(remove(cart,removed),"removed")
                self.assertEqual(remove(cart,kept),"denied")
                self.assertEqual(remove(cart,new_id()),"denied")
                self.assertEqual(remove(cart,removed,self.other),"denied")
                self.assertEqual(remove(unrelated,removed),"not-found")
                other,other_access=self.sessions[1]
                self.assertEqual(self.orders.remove(other.secret,other_access,other.client,self.scope,cart,removed),"denied")
                self.assertEqual(facts(),before)
                self.assertEqual(self.checkout(0,cart,order),record)
                self.assertEqual(self.orders.cancel_pending(session.secret,access,session.client,self.scope,order),"cancelled")
                cancelled=facts()
                self.assertEqual(remove(cart,removed),"removed")
                self.assertEqual(facts(),cancelled)
                self.assertEqual(self.reg.connection.execute("SELECT hold_id FROM order_lines WHERE order_id=?",(order,)).fetchall(),[(kept,)])

            def test_expired_hold_and_cart_remove(self):
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                hold=self.reserve(0);cart=self.cart(0,[hold])
                session,access=self.sessions[0]
                self.assertEqual(self.orders.remove(session.secret,access,session.client,self.scope,cart,hold),"removed")
                self.assertEqual(self.orders.remove(session.secret,access,session.client,self.scope,cart,hold),"removed")
                unrelated=self.cart(0,[])
                self.assertEqual(self.orders.remove(session.secret,access,session.client,self.scope,unrelated,hold),"not-found")
                other,other_access=self.sessions[1]
                self.assertEqual(self.orders.remove(other.secret,other_access,other.client,self.scope,cart,hold),"denied")
                self.assertEqual(self.checkout(0,cart,new_id())["state"],"empty")
                hold2=self.reserve(0);cart2=self.cart(0,[hold2])
                self.epoch+=301
                access=self.attendee_issuer.issue(self.subjects[0],"reg.attendee.read-self reg.order.read-self").access
                self.sessions[0]=(self.auth.open_session(access,"website-attendee"),access)
                self.assertEqual(self.checkout(0,cart2,new_id())["state"],"hold-unavailable")

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(OrderTests))
        sys.path.remove(str(staff))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
