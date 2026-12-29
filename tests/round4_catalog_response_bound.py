"""Actual owning public catalog limit on synthetic convention inventory."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id
from reg_system.catalog import CatalogSales
from reg_system.domain import EventScope,DomainError,migrate

START="2027-01-01T00:00:00.000Z"
END="2027-12-01T00:00:00.000Z"
FUTURE="2027-02-01T00:00:00.000Z"

class CatalogBound(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.store=LocalStore(StoreConfig(Path(tmp.name)/"reg","LFC-Reg-System","test"))
        self.addCleanup(self.store.close);migrate(self.store)
        org=new_id();self.scope,self.other=EventScope(org,new_id()),EventScope(org,new_id())
        self.pools={}
        with self.store.transaction() as db:
            for scope in (self.scope,self.other):
                event=scope.event_id;pool=new_id();self.pools[event]=pool
                db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(event,org,"Synthetic event",START,END,"published",1,"1.0.0",START))
                db.execute("INSERT INTO ticket_pools VALUES(?,?,?,?,?)",(pool,org,event,"Fixture pool",100))
        self.sales=CatalogSales(self.store,None,None,clock=lambda:1800000000)
        refresh=patch.object(self.sales,"_fresh");refresh.start();self.addCleanup(refresh.stop)

    def tiers(self,count,scope=None,start=START):
        scope=scope or self.scope
        with self.store.transaction() as db:
            db.executemany("INSERT INTO ticket_tiers VALUES(?,?,?,?,?,?,?,?,?)",
                           [(new_id(),scope.org_id,scope.event_id,self.pools[scope.event_id],
                             "Fixture tier "+str(i),0,start,END,"verified-attendee") for i in range(count)])

    def test_exact_bound_complete(self):
        self.tiers(500)
        with patch.object(self.sales,"_available",wraps=self.sales._available) as calc:
            result=self.sales.public_catalog(self.scope)
        self.assertEqual(len(result),500);self.assertEqual(calc.call_count,1)
        self.assertEqual([r["tier_id"] for r in result],sorted(r["tier_id"] for r in result))

    def test_overfull_catalog_held_before_capacity_reads(self):
        self.tiers(501)
        with patch.object(self.sales,"_available",wraps=self.sales._available) as calc:
            with self.assertRaises(DomainError) as failure:self.sales.public_catalog(self.scope)
            self.assertEqual(str(failure.exception),"CATALOG_LIMIT")
            self.assertEqual(calc.call_count,0)

    def test_only_sale_window_counts_towards_bound(self):
        self.tiers(500);self.tiers(51,start=FUTURE)
        self.assertEqual(len(self.sales.public_catalog(self.scope)),500)

    def test_separately_selected_event_has_own_bound(self):
        self.tiers(501,self.other);self.tiers(1,self.scope)
        self.assertEqual(len(self.sales.public_catalog(self.scope)),1)
        with self.assertRaises(DomainError):self.sales.public_catalog(self.other)

if __name__=="__main__":unittest.main()
