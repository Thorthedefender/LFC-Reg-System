"""Owning history observation on a disposable migrated TEST database.
Synthetic attendee authority verifies the scoped self-read; no real accounts or payments.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from datetime import datetime,timedelta,timezone
import unittest
from unittest.mock import patch

from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id,format_timestamp
from lfc_foundation.config import Config
from lfc_foundation.identity import SyntheticAuthority,TrustPolicy
from reg_system.identity import AttendeeAuthority
from reg_system.domain import DomainError
from reg_system.domain import EventScope,migrate
from reg_system.orders import Orders
from reg_system.webapi.provider import RegistrationProvider

START="2027-01-01T00:00:00.000Z"
END="2027-12-01T00:00:00.000Z"


class HistoryRecency(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.store=LocalStore(StoreConfig(Path(temp.name)/"reg","LFC-Reg-System","test"))
        self.addCleanup(self.store.close)
        migrate(self.store)
        org=new_id()
        self.scope,self.other=EventScope(org,new_id()),EventScope(org,new_id())
        self.epoch=1800000000
        self.clock=lambda:self.epoch
        trust=TrustPolicy("https://attendee.synthetic.invalid","lfc-reg-api","attendee")
        issuer=SyntheticAuthority(Config(profile="test"),trust,clock=self.clock)
        class Introspector:
            def inspect(self,token):
                claims=issuer.inspect(token);claims["lfc_account_verified"]=True
                return claims
        self.authority=AttendeeAuthority(self.store,trust,Introspector(),clock=self.clock)
        self.token=issuer.issue(new_id(),"reg.order.read-self").access
        self.actor=self.authority.onboard(self.token)
        self.session=self.authority.open_session(self.token,"website-attendee").secret
        with self.store.transaction() as db:
            for scope in (self.scope,self.other):
                db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",
                           (scope.event_id,org,"Fixture event",START,END,"published",1,"1.0.0",START))
                db.execute("INSERT INTO fee_policies VALUES(?,?,?,?,?)",(org,scope.event_id,1,0,0))
        self.provider=SimpleNamespace(staff=None,clock=self.clock)
        self.principal=self.authority.session_principal(self.session,self.token,"website-attendee")

    def order(self,n,day,scope=None,*,state="confirmed",expires=END,actor=None):
        actor=actor or self.actor
        scope=scope or self.scope
        order=f"00000000-0000-4000-8000-{n:012x}"
        cart=new_id()
        created=format_timestamp(datetime(2027,1,1,tzinfo=timezone.utc)+timedelta(days=day))
        with self.store.transaction() as db:
            db.execute("INSERT INTO carts VALUES(?,?,?,?,?)",(cart,scope.org_id,scope.event_id,actor,"checked-out"))
            db.execute("INSERT INTO reg_orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (order,cart,scope.org_id,scope.event_id,actor,0,0,0,0,0,1,expires,state,created))
        return order

    def response(self,scope=None):
        scope=scope or self.scope
        return RegistrationProvider.order_operation(self.provider,self.store,self.authority,self.principal,
                scope,"history",{},(self.session,self.token,"website-attendee",scope))

    def history(self,scope=None):
        result=self.response(scope)
        return [r["order_id"] for r in result["orders"]],result["truncated"]

    def test_newest_first_not_uuid_order(self):
        a=self.order(1,0);b=self.order(2,1);c=self.order(3,2)
        self.assertEqual(self.history(),([c,b,a],False))

    def test_recent_order_retained_above_bound(self):
        for n in range(1,102):self.order(n,0)
        latest=self.order(200,1)
        rows,limited=self.history()
        self.assertEqual(len(rows),100)
        self.assertEqual(rows[0],latest)
        self.assertTrue(limited)

    def test_same_timestamp_stable_id_order(self):
        b=self.order(2,0);a=self.order(1,0)
        self.assertEqual(self.history(),([a,b],False))

    def test_exact_bound_not_truncated(self):
        for n in range(1,101):self.order(n,0)
        rows,limited=self.history()
        self.assertEqual(len(rows),100);self.assertFalse(limited)

    def test_same_cutoff_for_each_order(self):
        boundary=format_timestamp(datetime.fromtimestamp(self.epoch+1,tz=timezone.utc))
        before=format_timestamp(datetime.fromtimestamp(self.epoch,tz=timezone.utc))
        self.order(1,1,state="pending",expires=boundary)
        self.order(2,0,state="pending",expires=boundary)
        with patch.object(Orders,"now",side_effect=[before,boundary,boundary]) as clock:
            rows=self.response()["orders"]
            self.assertEqual([r["state"] for r in rows],["pending","pending"])
            self.assertEqual(clock.call_count,1)

    def test_full_history_uses_one_owning_order_observation(self):
        for n in range(1,101):self.order(n,0)
        statements=[]
        self.store.connection.set_trace_callback(statements.append)
        try:
            before=self.store.connection.total_changes
            with patch.object(self.authority.policy,"evaluate",wraps=self.authority.policy.evaluate) as policy:
                result=self.response()
                self.assertEqual(policy.call_count,100)
            self.assertEqual(before,self.store.connection.total_changes)
        finally:self.store.connection.set_trace_callback(None)
        self.assertEqual(len(result["orders"]),100)
        self.assertEqual(len([s for s in statements if "FROM reg_orders" in s]),1)

    def test_pending_payment_keeps_expired_order_pending(self):
        cutoff=format_timestamp(datetime.fromtimestamp(self.epoch,tz=timezone.utc))
        pending=self.order(1,1,state="pending",expires=cutoff)
        expired=self.order(2,0,state="pending",expires=cutoff)
        with self.store.transaction() as db:
            db.execute("UPDATE reg_orders SET subtotal_minor=100,total_minor=100 WHERE id IN (?,?)",(pending,expired))
            db.execute("INSERT INTO payment_intents VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (new_id(),self.scope.org_id,self.scope.event_id,pending,self.actor,100,0,0,0,"pending",new_id()))
        rows=self.response()["orders"]
        self.assertEqual([(r["order_id"],r["state"]) for r in rows],[(pending,"pending"),(expired,"expired")])
        for row in rows:self.assertNotIn("_receipt_payment",row)
        self.assertEqual(rows[0],Orders(self.store,self.authority,None,clock=self.clock).read(
            self.session,self.token,"website-attendee",self.scope,pending))

    def test_per_order_policy_denial_fails_whole_history(self):
        self.order(1,1);self.order(2,0)
        with patch.object(self.authority.policy,"evaluate",return_value=SimpleNamespace(allowed=False)):
            with self.assertRaisesRegex(DomainError,"ORDER_PERMISSION_DENIED"):self.response()

    def test_other_actor_and_revoked_session(self):
        other=new_id()
        with self.store.transaction() as db:
            db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",
                (other,"fixture-other","fixture-other","active",0,0))
        mine=self.order(1,0);self.order(2,1,actor=other)
        self.assertEqual(self.history(),([mine],False))
        self.authority.close_session(self.session,self.token,"website-attendee")
        with self.assertRaises(DomainError):self.response()

    def test_selected_event_history_and_empty(self):
        self.assertEqual(self.history(),([],False))
        a=self.order(1,0,self.scope)
        b=self.order(2,1,self.other)
        self.assertEqual(self.history(self.scope),([a],False))
        self.assertEqual(self.history(self.other),([b],False))


if __name__=="__main__":unittest.main()
