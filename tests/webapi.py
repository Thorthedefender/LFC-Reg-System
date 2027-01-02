"""Actual TLS registration surface against independently pinned Staff provider."""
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
        from reg_system.webapi import RegistrationProvider,RegistrationServer
        from reg_system.webapi.provider import FIELDS
        from reg_system.badges.credential import BadgeCredential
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

        class WebApiTests(unittest.TestCase):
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
                            "2027-01-01T00:00:00.000Z","2027-12-01T00:00:00.000Z")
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
                self.recovery_challenge=None
                class Introspector:
                    def inspect(self,token):
                        claims=parent.attendee_issuer.inspect(token);claims["lfc_account_verified"]=True
                        if parent.recovery_challenge is not None:
                            claims["lfc_recovery_verified"]=True;claims["lfc_recovery_challenge"]=parent.recovery_challenge
                        return claims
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


            def test_public_availability_session_checkout_and_badge(self):
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                signing=Ed25519PrivateKey.generate()
                rail=SyntheticRail(self.root/"rail",SecretValue(signing.private_bytes_raw()),profile="test")
                badge_key=Ed25519PrivateKey.generate()
                credential=BadgeCredential(SecretValue(badge_key.private_bytes_raw()),badge_key.public_key().public_bytes_raw(),profile="test")
                provider=RegistrationProvider(self.reg_root,self.attendee_trust,self.introspector,self.client,
                    profile="test",clock=self.clock,rail=rail,settlement_key=signing.public_key().public_bytes_raw(),badge_credential=credential)
                manifest=json.loads((ROOT/"src/reg_system/webapi/registration-v1.json").read_text())
                self.assertEqual(manifest["post"],{k:list(v) for k,v in FIELDS.items()})
                with RegistrationServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        pub=f"/public/v1/orgs/{self.org}/events/{self.scope.event_id}/catalog"
                        path=f"/attendee/v1/orgs/{self.org}/events/{self.scope.event_id}/registration/"
                        initial=client.request("GET",pub,timeout=3).value
                        # Bounded local TLS load across independent clients; correctness, not production throughput.
                        def read_catalog(_):
                            c=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                            return c.request("GET",pub,timeout=8).value["tiers"][0]["remaining"]
                        with ThreadPoolExecutor(max_workers=4) as pool:
                            self.assertEqual(list(pool.map(read_catalog,range(20))),[3]*20)

                        self.assertEqual(initial["tiers"][0]["remaining"],3)
                        self.assertEqual(set(initial["tiers"][0]),set(manifest["tier_fields"]))
                        subject=new_id()
                        token=self.attendee_issuer.issue(subject,"reg.attendee.read-self reg.order.read-self").access
                        def call(command,data,access=token):
                            return client.request("POST",path+command,payload=data,authorization="Bearer "+access,timeout=3).value
                        self.assertEqual(call("onboard",{}),{"state":"verified"})
                        self.assertEqual(call("onboard",{}),{"state":"verified"})
                        session=call("session-open",{})["session"]
                        def own(command,data=None,access=token,s=session):
                            return call(command,{"session":s,**(data or {})},access)
                        self.assertEqual(own("profile-current"),{"profile":None,"consents":[]})
                        profile=new_id();fields={"attendee_id":profile,"display_name":"Synthetic web fixture"}
                        self.assertEqual(own("profile-create",fields)["state"],"created")
                        self.assertEqual(own("profile-create",fields)["state"],"created")
                        self.assertEqual(own("profile-current")["profile"]["attendee_id"],profile)
                        hold,cart,order,payment=[new_id() for _ in range(4)]
                        reservation={"request_id":hold,"tier_id":self.tier,"quantity":1,"discount_code":None}
                        held=own("reserve",reservation)
                        self.assertEqual(held["status"],"held")
                        self.assertEqual(own("reserve",reservation),held)
                        self.assertEqual(client.request("GET",pub,timeout=3).value["tiers"][0]["remaining"],2)
                        self.assertEqual(own("cart-create",{"cart_id":cart})["state"],"created")
                        self.assertEqual(own("cart-add",{"cart_id":cart,"hold_id":hold})["state"],"added")
                        # A removed seat must be released exactly once and a
                        # lost response must not leave the browser in doubt.
                        spare=new_id()
                        self.assertEqual(own("reserve",{**reservation,"request_id":spare})["status"],"held")
                        self.assertEqual(own("cart-add",{"cart_id":cart,"hold_id":spare})["state"],"added")
                        self.assertEqual(client.request("GET",pub,timeout=3).value["tiers"][0]["remaining"],1)
                        removal={"cart_id":cart,"hold_id":spare}
                        self.assertEqual(own("cart-remove",removal),{"state":"removed"})
                        self.assertEqual(own("cart-remove",removal),{"state":"removed"})
                        self.assertEqual(client.request("GET",pub,timeout=3).value["tiers"][0]["remaining"],2)
                        self.assertEqual(own("cart-remove",{"cart_id":cart,"hold_id":new_id()}),{"state":"not-found"})
                        self.assertEqual(own("cart-add",removal),{"state":"hold-unavailable"})
                        self.assertEqual(self.reg.connection.execute("SELECT state FROM ticket_holds WHERE id=?",(spare,)).fetchone(),("released",))
                        self.assertEqual(self.reg.connection.execute("SELECT active FROM cart_items WHERE hold_id=?",(spare,)).fetchone(),(0,))
                        self.assertEqual(own("checkout",{"cart_id":cart,"order_id":order})["state"],"pending")
                        # A delayed exact receipt acknowledgement remains read-only
                        # even if another session already checked out the rest.
                        before=(self.reg.connection.execute("SELECT * FROM ticket_holds ORDER BY id").fetchall(),
                                self.reg.connection.execute("SELECT * FROM cart_items ORDER BY hold_id").fetchall(),
                                self.reg.connection.execute("SELECT * FROM reg_orders ORDER BY id").fetchall(),
                                self.reg.connection.execute("SELECT * FROM order_lines ORDER BY hold_id").fetchall())
                        second_session=call("session-open",{})["session"]
                        self.assertEqual(own("cart-remove",removal,s=second_session),{"state":"removed"})
                        with self.assertRaises(CommunicationError):own("cart-remove",{"cart_id":cart,"hold_id":hold})
                        self.assertEqual(before,(self.reg.connection.execute("SELECT * FROM ticket_holds ORDER BY id").fetchall(),
                                                 self.reg.connection.execute("SELECT * FROM cart_items ORDER BY hold_id").fetchall(),
                                                 self.reg.connection.execute("SELECT * FROM reg_orders ORDER BY id").fetchall(),
                                                 self.reg.connection.execute("SELECT * FROM order_lines ORDER BY hold_id").fetchall()))
                        self.assertEqual(own("reserve",reservation),{"status":"converted","reservation_id":hold})
                        self.assertEqual(own("test-payment",{"order_id":order,"payment_id":payment})["state"],"captured")
                        self.assertEqual(own("checkout",{"cart_id":cart,"order_id":order})["state"],"confirmed")
                        self.assertEqual(own("cart-remove",removal),{"state":"removed"})
                        history=own("history")
                        self.assertEqual(history["orders"][0]["order_id"],order)
                        self.assertEqual(history["orders"][0]["state"],"confirmed")
                        self.assertEqual(own("order-lines",{"order_id":order})["lines"],[{"hold_id":hold,"quantity":1}])
                        self.assertNotIn("actor_id",history["orders"][0])
                        badge=own("badge-issue",{"order_id":order,"hold_id":hold,"slot":1})
                        self.assertEqual(credential.verify(badge["credential"])["badge_id"],badge["badge_id"])
                        other_token=self.sessions[1][1]
                        with self.assertRaises(CommunicationError):own("history",access=other_token)
                        s2=self.sessions[1][0].secret
                        self.assertEqual(own("history",access=other_token,s=s2)["orders"],[])
                        self.assertNotEqual(own("profile-current",access=other_token,s=s2)["profile"]["attendee_id"],profile)
                        with self.assertRaises(CommunicationError):own("cart-remove",removal,access=other_token,s=s2)
                        with self.assertRaises(CommunicationError):own("order-lines",{"order_id":order},access=other_token,s=s2)
                        with self.assertRaises(CommunicationError):own("badge-issue",{"order_id":order,"hold_id":hold,"slot":1},access=other_token,s=s2)
                        with self.assertRaises(CommunicationError):own("test-payment",{"order_id":order,"payment_id":payment,"card":"synthetic prohibited"})
                        self.assertEqual(own("session-close"),{"state":"closed"})
                        with self.assertRaises(CommunicationError):own("history")
                        with self.assertRaises(CommunicationError):own("cart-remove",removal)
                        with self.assertRaises(CommunicationError):own("reserve",reservation)
                        with self.assertRaises(CommunicationError):own("checkout",{"cart_id":cart,"order_id":order})
                        with self.assertRaises(CommunicationError):own("order-lines",{"order_id":order})
                    finally:server.shutdown();thread.join(3)

            def test_returning_profile_and_issuer_bound_recovery_tls(self):
                provider=RegistrationProvider(self.reg_root,self.attendee_trust,self.introspector,self.client,profile="test",clock=self.clock)
                with RegistrationServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        path=f"/attendee/v1/orgs/{self.org}/events/{self.scope.event_id}/registration/"
                        def call(action,token,body):return client.request("POST",path+action,payload=body,authorization="Bearer "+token,timeout=3).value
                        session,access=self.sessions[0]
                        original=call("profile-current",access,{"session":session.secret})["profile"]
                        challenge=call("recovery-begin",access,{})["challenge"]
                        with self.assertRaises(CommunicationError):call("recovery-complete",access,{"challenge":challenge})
                        self.epoch+=1;self.recovery_challenge=sha256(challenge.encode()).hexdigest()
                        wrong=self.attendee_issuer.issue(self.subjects[1],"reg.attendee.read-self reg.order.read-self").access
                        with self.assertRaises(CommunicationError):call("recovery-complete",wrong,{"challenge":challenge})
                        fresh=self.attendee_issuer.issue(self.subjects[0],"reg.attendee.read-self reg.order.read-self").access
                        self.assertEqual(call("recovery-complete",fresh,{"challenge":challenge}),{"state":"recovered"})
                        with self.assertRaises(CommunicationError):call("profile-current",access,{"session":session.secret})
                        with self.assertRaises(CommunicationError):call("recovery-complete",fresh,{"challenge":challenge})
                        renewed=call("session-open",fresh,{})["session"]
                        self.assertEqual(call("profile-current",fresh,{"session":renewed})["profile"],original)
                    finally:server.shutdown();thread.join(3)

            def test_native_attendee_audience_and_session_isolation(self):
                from reg_system.webapi.provider import ANDROID_CLIENT,ANDROID_AUDIENCE,ANDROID_FIELDS
                native_trust=TrustPolicy(self.attendee_trust.issuer,ANDROID_AUDIENCE,"attendee")
                native_issuer=SyntheticAuthority(Config(profile="test"),native_trust,clock=self.clock)
                native_proof=native_issuer.issue(self.subjects[0],"reg.attendee.read-self reg.order.read-self").access
                web_session,web_proof=self.sessions[0]
                parent=self
                class NativeIntrospector:
                    def inspect(self,token):
                        if token==web_proof:return parent.introspector.inspect(token)
                        claims=native_issuer.inspect(token);claims["lfc_account_verified"]=True
                        return claims
                class MultiAudience(NativeIntrospector):
                    def inspect(self,token):
                        claims=super().inspect(token);claims["aud"]=[ANDROID_AUDIENCE,parent.attendee_trust.audience]
                        return claims
                introspector=NativeIntrospector()
                with self.assertRaises(DomainError):
                    RegistrationProvider(self.reg_root,self.attendee_trust,introspector,self.client,profile="test",client=ANDROID_CLIENT)
                with self.assertRaises(DomainError):
                    RegistrationProvider(self.reg_root,native_trust,introspector,self.client,profile="test")
                self.admin.fee_policy(self.admin_token,self.scope,1,0,0)
                signing=Ed25519PrivateKey.generate()
                rail=SyntheticRail(self.root/"native-rail",SecretValue(signing.private_bytes_raw()),profile="test")
                provider=RegistrationProvider(self.reg_root,native_trust,introspector,self.client,profile="test",clock=self.clock,client=ANDROID_CLIENT,rail=rail,settlement_key=signing.public_key().public_bytes_raw())
                multi=RegistrationProvider(self.reg_root,native_trust,MultiAudience(),self.client,profile="test",clock=self.clock,client=ANDROID_CLIENT)
                self.assertEqual(multi.invoke(native_proof,self.org,self.scope.event_id,"session-open",{})[0],403)
                manifest=json.loads((ROOT/"src/reg_system/webapi/android-registration-v1.json").read_text())
                self.assertEqual(manifest["post"],{k:list(v) for k,v in ANDROID_FIELDS.items()})
                with RegistrationServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        path=f"/android-attendee/v1/orgs/{self.org}/events/{self.scope.event_id}/registration/"
                        def call(action,token,body,root=path):
                            return client.request("POST",root+action,payload=body,authorization="Bearer "+token,timeout=3).value
                        with self.assertRaises(CommunicationError):call("session-open",web_proof,{})
                        with self.assertRaises(CommunicationError):call("session-open",native_proof,{},path.replace("/android-attendee/","/attendee/"))
                        session=call("session-open",native_proof,{})["session"]
                        profile=call("profile-current",native_proof,{"session":session})["profile"]
                        previous=self.auth.read_profile(web_session.secret,web_proof,"website-attendee",self.scope,profile["attendee_id"])
                        self.assertIsNotNone(previous)
                        hold,cart,order,payment=[new_id() for _ in range(4)]
                        def own(action,**fields):return call(action,native_proof,{"session":session,**fields})
                        self.assertEqual(own("reserve",request_id=hold,tier_id=self.tier,quantity=1,discount_code=None)["status"],"held")
                        self.assertEqual(own("cart-create",cart_id=cart)["state"],"created")
                        self.assertEqual(own("cart-add",cart_id=cart,hold_id=hold)["state"],"added")
                        self.assertEqual(own("checkout",cart_id=cart,order_id=order)["state"],"pending")
                        pending=own("receipt",order_id=order);self.assertFalse(pending["receipt_available"]);self.assertEqual(pending["payment_status"],"pending")
                        self.assertEqual(own("test-payment",order_id=order,payment_id=payment)["state"],"captured")
                        receipt=own("receipt",order_id=order)
                        self.assertTrue(receipt["receipt_available"]);self.assertEqual(receipt["net_paid_minor"],1001)
                        self.assertEqual(receipt["order_id"],order);self.assertEqual(receipt["items"][0]["label"],"Synthetic tier")
                        self.assertNotIn("actor_id",receipt);self.assertNotIn("payment_id",receipt)
                        # The native Android route shares the owning receipt check;
                        # inconsistent amounts are unavailable, not invalid input.
                        with self.reg.transaction() as db:
                            db.execute("UPDATE payment_intents SET captured_minor=1000 WHERE order_id=?",(order,))
                        before=self.reg.connection.execute("SELECT * FROM payment_intents WHERE order_id=?",(order,)).fetchone()
                        with self.assertRaises(CommunicationError) as denied:own("receipt",order_id=order)
                        self.assertEqual(denied.exception.status,503)
                        self.assertEqual(self.reg.connection.execute("SELECT * FROM payment_intents WHERE order_id=?",(order,)).fetchone(),before)
                        with self.reg.transaction() as db:
                            db.execute("UPDATE payment_intents SET captured_minor=1001 WHERE order_id=?",(order,))
                        self.assertEqual(own("receipt",order_id=order)["net_paid_minor"],1001)
                        other=native_issuer.issue(self.subjects[1],"reg.attendee.read-self reg.order.read-self").access
                        other_session=call("session-open",other,{})["session"]
                        with self.assertRaises(CommunicationError):call("receipt",other,{"session":other_session,"order_id":order})
                        with self.assertRaises(CommunicationError):call("receipt",native_proof,{"session":session,"order_id":order},path.replace(self.scope.event_id,self.other.event_id))
                        web_provider=RegistrationProvider(self.reg_root,self.attendee_trust,self.introspector,self.client,profile="test",clock=self.clock)
                        self.assertEqual(web_provider.invoke(web_proof,self.org,self.scope.event_id,"receipt",{"session":web_session.secret,"order_id":order})[0],400)
                        with self.assertRaises(CommunicationError):call("profile-current",native_proof,{"session":web_session.secret})
                        with self.assertRaises(DomainError):self.auth.session_principal(session,web_proof,"website-attendee")
                        self.assertEqual(call("session-close",native_proof,{"session":session}),{"state":"closed"})
                        with self.assertRaises(CommunicationError):call("profile-current",native_proof,{"session":session})
                        with self.assertRaises(CommunicationError):own("receipt",order_id=order)
                        with self.assertRaises(CommunicationError):own("order-lines",order_id=order)
                        self.assertIsNotNone(self.auth.session_principal(web_session.secret,web_proof,"website-attendee"))
                    finally:server.shutdown();thread.join(3)


            def test_public_catalog_sale_cutoff_and_as_of_share_observation(self):
                from datetime import datetime,timezone
                from unittest.mock import patch
                from lfc_foundation.values import format_timestamp
                now=self.epoch
                stamp=lambda t:format_timestamp(datetime.fromtimestamp(t,timezone.utc))
                with self.reg.transaction() as db:
                    db.execute("UPDATE ticket_tiers SET sale_ends=? WHERE id=?",(stamp(now+1),self.tier))
                future=new_id()
                self.assertEqual(self.admin.tier(self.admin_token,self.scope,future,self.pool,"Later sale",0,
                    stamp(now+1),"2027-12-01T00:00:00.000Z","verified-attendee"),"created")
                original=self.client.reference
                def advance_after_tls(scope):
                    result=original(scope)
                    self.epoch+=1
                    return result
                provider=RegistrationProvider(self.reg_root,self.attendee_trust,self.introspector,self.client,profile="test",clock=self.clock)
                with RegistrationServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        path=f"/public/v1/orgs/{self.org}/events/{self.scope.event_id}/catalog"
                        available=CatalogSales._available
                        def advance_after_pool(db,pool,at):
                            value=available(db,pool,at)
                            self.epoch+=1
                            return value
                        with patch.object(self.client,"reference",side_effect=advance_after_tls),patch.object(CatalogSales,"_available",side_effect=advance_after_pool):
                            result=client.request("GET",path,timeout=3).value
                        self.assertEqual(result["as_of"],stamp(now+1))
                        self.assertEqual([r["tier_id"] for r in result["tiers"]],[future])
                    finally:server.shutdown();thread.join(3)

            def test_profile_create_receipt_survives_staff_closure(self):
                from unittest.mock import patch
                provider=RegistrationProvider(self.reg_root,self.attendee_trust,self.introspector,self.client,profile="test",clock=self.clock)
                with RegistrationServer(provider,TlsServerPolicy(self.cert,self.key),profile="test") as server:
                    thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                    try:
                        client=ApiClient(HttpTransport(f"https://127.0.0.1:{server.server_port}",tls_policy=TlsClientPolicy(ca_file=self.cert)),retry=RetryPolicy(attempts=1))
                        path=f"/attendee/v1/orgs/{self.org}/events/{self.scope.event_id}/registration/"
                        def call(command,body,access):
                            return client.request("POST",path+command,payload=body,authorization="Bearer "+access,timeout=3).value
                        token=self.attendee_issuer.issue(new_id(),"reg.attendee.read-self reg.order.read-self").access
                        self.assertEqual(call("onboard",{},token),{"state":"verified"})
                        session=call("session-open",{},token)["session"]
                        fields={"session":session,"attendee_id":new_id(),"display_name":"Synthetic returning attendee"}
                        self.assertEqual(call("profile-create",fields,token),{"state":"created"})
                        before=self.reg.connection.execute("SELECT * FROM attendees ORDER BY id").fetchall()
                        with LocalStore(StoreConfig(self.staff_root,"LFC-Staff-System","test")) as staff_store:
                            self.assertEqual(StaffRepository(staff_store).transition(StaffScope(self.org,self.scope.event_id),1,"closed"),"updated")
                        # First prove the owning reference really returns closed over TLS.
                        self.assertEqual(self.repo.refresh_event(self.scope,self.client,provider.now()),"refreshed")
                        self.assertEqual(self.repo.event(self.scope)["state"],"closed")
                        self.assertEqual(call("profile-create",fields,token),{"state":"created"})
                        self.assertEqual(call("profile-create",{**fields,"display_name":"Altered name"},token),{"state":"conflict"})
                        with self.assertRaises(CommunicationError):
                            call("profile-create",{**fields,"attendee_id":new_id()},token)
                        # Even an unavailable Staff reference cannot erase an
                        # authenticated existing profile receipt.
                        with patch.object(self.client,"reference",side_effect=AssertionError("Unexpected Staff lookup")):
                            self.assertEqual(call("profile-create",fields,token),{"state":"created"})
                        other,other_token=self.sessions[1]
                        with self.assertRaises(CommunicationError):
                            call("profile-create",{**fields,"session":other.secret},other_token)
                        self.assertEqual(call("session-close",{"session":session},token),{"state":"closed"})
                        with self.assertRaises(CommunicationError):
                            call("profile-create",fields,token)
                        self.assertEqual(self.reg.connection.execute("SELECT * FROM attendees ORDER BY id").fetchall(),before)
                    finally:server.shutdown();thread.join(3)

            def test_public_outage_and_synthetic_rail_disabled(self):
                provider=RegistrationProvider(self.reg_root,self.attendee_trust,self.introspector,self.client,profile="test",clock=self.clock)
                self.assertEqual(provider.public(self.org,self.other.event_id)[0],503)
                session,token=self.sessions[0]
                self.assertEqual(provider.invoke(token,self.org,self.scope.event_id,"test-payment",{"session":session.secret,"order_id":new_id(),"payment_id":new_id()}),(200,{"state":"payment-unavailable"}))

        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(WebApiTests))
        return 0 if result.wasSuccessful() else 1


if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute()))
