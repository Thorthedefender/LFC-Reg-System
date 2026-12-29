"""Owning history selection on a disposable migrated database.

The already-authorized per-order read is a fixture boundary. This test calls
only the local history projection, not login, grant or payment operations.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from datetime import datetime,timedelta,timezone
import unittest
from unittest.mock import patch

from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id,format_timestamp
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
        self.actor=new_id()
        with self.store.transaction() as db:
            db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",
                       (self.actor,"fixture","fixture","active",0,0))
            for scope in (self.scope,self.other):
                db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",
                           (scope.event_id,org,"Fixture event",START,END,"published",1,"1.0.0",START))
                db.execute("INSERT INTO fee_policies VALUES(?,?,?,?,?)",(org,scope.event_id,1,0,0))
        self.provider=SimpleNamespace(staff=None,clock=lambda:1800000000)
        self.principal=SimpleNamespace(actor_id=self.actor)

    def order(self,n,day,scope=None):
        scope=scope or self.scope
        order=f"00000000-0000-4000-8000-{n:012x}"
        cart=new_id()
        created=format_timestamp(datetime(2027,1,1,tzinfo=timezone.utc)+timedelta(days=day))
        with self.store.transaction() as db:
            db.execute("INSERT INTO carts VALUES(?,?,?,?,?)",(cart,scope.org_id,scope.event_id,self.actor,"checked-out"))
            db.execute("INSERT INTO reg_orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (order,cart,scope.org_id,scope.event_id,self.actor,0,0,0,0,0,1,END,"confirmed",created))
        return order

    def history(self,scope=None):
        scope=scope or self.scope
        with patch.object(Orders,"read",side_effect=lambda *args:{"order_id":args[-1]}) as read:
            result=RegistrationProvider.order_operation(self.provider,self.store,None,self.principal,
                                                        scope,"history",{},())
            self.assertEqual(read.call_count,len(result["orders"]))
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

    def test_selected_event_history_and_empty(self):
        self.assertEqual(self.history(),([],False))
        a=self.order(1,0,self.scope)
        b=self.order(2,1,self.other)
        self.assertEqual(self.history(self.scope),([a],False))
        self.assertEqual(self.history(self.other),([b],False))


if __name__=="__main__":unittest.main()
