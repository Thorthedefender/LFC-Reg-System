"""Local owning-schema public catalog with synthetic inventory only."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import sqlite3
from unittest.mock import patch
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id
from reg_system.catalog import CatalogSales
from reg_system.domain import EventScope,migrate

START="2027-01-01T00:00:00.000Z"
END="2027-12-01T00:00:00.000Z"
NOW="2027-01-15T08:00:00.000Z"

class PoolObservations(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.store=LocalStore(StoreConfig(Path(temp.name)/"reg","LFC-Reg-System","test"))
        self.addCleanup(self.store.close)
        migrate(self.store)
        self.scope=EventScope(new_id(),new_id())
        self.pool,self.other_pool,self.actor=new_id(),new_id(),new_id()
        self.a,self.b,self.c,self.future=new_id(),new_id(),new_id(),new_id()
        org,event=self.scope.org_id,self.scope.event_id
        with self.store.transaction() as db:
            db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(event,org,"Synthetic event",START,END,"published",1,"1.0.0",NOW))
            db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",(self.actor,"synthetic-fixture","synthetic-fixture","active",0,0))
            db.executemany("INSERT INTO ticket_pools VALUES(?,?,?,?,?)",[(self.pool,org,event,"Shared pool",10),(self.other_pool,org,event,"Other pool",5)])
            db.executemany("INSERT INTO ticket_tiers VALUES(?,?,?,?,?,?,?,?,?)",
                [(self.a,org,event,self.pool,"Tier A",0,START,END,"verified-attendee"),
                 (self.b,org,event,self.pool,"Tier B",100,START,END,"verified-attendee"),
                 (self.c,org,event,self.other_pool,"Tier C",0,START,END,"verified-attendee"),
                 (self.future,org,event,self.other_pool,"Future sale",0,"2027-02-01T00:00:00.000Z",END,"verified-attendee")])
        self.epoch=1800000000
        self.sales=CatalogSales(self.store,None,None,clock=lambda:self.epoch)
        # Only the external refresh boundary is replaced. The actual public
        # projection, owning schema and capacity calculation are exercised.
        refresh=patch.object(self.sales,"_fresh")
        self.refresh=refresh.start();self.addCleanup(refresh.stop)

    def hold(self, quantity, expires, state="held"):
        with self.store.transaction() as db:
            db.execute("INSERT INTO ticket_holds VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (new_id(),self.scope.org_id,self.scope.event_id,self.actor,self.a,self.pool,quantity,None,None,0,0,0,expires,state))

    def catalog(self):
        return {row["tier_id"]:row for row in self.sales.public_catalog(self.scope)}

    def test_shared_pool_observed_once_in_one_catalog(self):
        with patch.object(self.sales,"_available",wraps=self.sales._available) as calc:
            rows=self.catalog()
            self.assertEqual(calc.call_count,2)
        self.assertEqual(rows[self.a]["remaining"],rows[self.b]["remaining"])
        self.assertEqual(rows[self.c]["remaining"],5)
        self.refresh.assert_called_once()

    def test_many_tiers_do_not_repeat_pool_reads(self):
        org,event=self.scope.org_id,self.scope.event_id
        with self.store.transaction() as db:
            db.executemany("INSERT INTO ticket_tiers VALUES(?,?,?,?,?,?,?,?,?)",
                [(new_id(),org,event,self.pool,"Additional tier "+str(i),0,START,END,"verified-attendee") for i in range(60)])
        with patch.object(self.sales,"_available",wraps=self.sales._available) as calc:
            rows=self.catalog()
            self.assertEqual(len(rows),63)
            self.assertEqual(calc.call_count,2)

    def test_pending_and_expired_holds_use_existing_quantity_semantics(self):
        self.hold(3,END)
        self.hold(2,START)
        self.hold(4,END,"released")
        rows=self.catalog()
        self.assertEqual(rows[self.a]["remaining"],7)
        self.assertEqual(rows[self.b]["remaining"],7)
        self.assertEqual(rows[self.c]["remaining"],5)

    def test_new_read_recomputes_pool_and_old_values_not_cached(self):
        self.assertEqual(self.catalog()[self.b]["remaining"],10)
        self.hold(2,END)
        self.assertEqual(self.catalog()[self.b]["remaining"],8)
        self.assertEqual(self.refresh.call_count,2)

    def test_unsold_future_tier_not_in_projection(self):
        self.assertNotIn(self.future,self.catalog())

    def test_closed_event_returns_empty(self):
        with self.store.transaction() as db:
            db.execute("UPDATE event_refs SET state='closed' WHERE event_id=?",(self.scope.event_id,))
        self.assertEqual(self.catalog(),{})

    def test_two_pools_observe_one_owning_snapshot(self):
        # A separate fixture connection attempts an atomic capacity update
        # after the first pool was read. The response must not mix revisions.
        observed=[]
        original=self.sales._available
        def interleave(db,pool,now):
            value=original(db,pool,now)
            if not observed:
                writer=sqlite3.connect(self.store.path,timeout=0,isolation_level=None)
                try:
                    writer.execute("BEGIN IMMEDIATE")
                    writer.execute("UPDATE ticket_pools SET capacity=capacity-2 WHERE event_id=?",(self.scope.event_id,))
                    writer.commit()
                    observed.append("committed")
                except sqlite3.OperationalError as exc:
                    writer.rollback()
                    if "locked" not in str(exc):raise
                    observed.append("held")
                finally:writer.close()
            return value
        with patch.object(self.sales,"_available",side_effect=interleave):
            rows=self.catalog()
        self.assertEqual((rows[self.a]["remaining"],rows[self.c]["remaining"]),(10,5))
        self.assertEqual(observed,["held"])
        with self.store.transaction() as db:
            db.execute("UPDATE ticket_pools SET capacity=capacity-2 WHERE event_id=?",(self.scope.event_id,))
        new=self.catalog()
        self.assertEqual((new[self.a]["remaining"],new[self.c]["remaining"]),(8,3))

if __name__=="__main__":
    unittest.main()
