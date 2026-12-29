"""Owning non-destructive privacy review queue on disposable TEST data."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from datetime import datetime,timezone
import unittest
from unittest.mock import Mock
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id
from reg_system.domain import EventScope,migrate
from reg_system.reporting.privacy import PrivacyReview,ACTION

START="2027-01-01T00:00:00.000Z"
CUTOFF="2027-01-02T00:00:00.000Z"
AFTER="2027-01-02T00:00:01.000Z"
END="2027-12-01T00:00:00.000Z"
EPOCH=int(datetime(2027,1,2,tzinfo=timezone.utc).timestamp())
def ident(n):return f"00000000-0000-4000-8000-{n:012x}"

class PrivacyQueue(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.store=LocalStore(StoreConfig(Path(temp.name)/"reg","LFC-Reg-System","test"))
        self.addCleanup(self.store.close);migrate(self.store)
        org=new_id();self.scope,self.other=EventScope(org,new_id()),EventScope(org,new_id())
        self.attendees={};self.actor=new_id()
        with self.store.transaction() as db:
            db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",(self.actor,"fixture","fixture","active",0,0))
            for scope in (self.scope,self.other):
                db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(scope.event_id,org,"Fixture event",START,END,"published",1,"1.0.0",START))
                attendee=new_id();self.attendees[scope.event_id]=attendee
                db.execute("INSERT INTO attendees VALUES(?,?,?,?,?,?)",(attendee,org,scope.event_id,self.actor,"Synthetic attendee",CUTOFF))
        self.principal=SimpleNamespace(actor_id=new_id())
        self.desk=SimpleNamespace(store=self.store,now=Mock(return_value=EPOCH),
                                  require=Mock(return_value=self.principal),audit=Mock())
    def request(self,n,state,when=START,scope=None):
        scope=scope or self.scope;request=ident(n)
        with self.store.transaction() as db:
            db.execute("INSERT INTO privacy_requests VALUES(?,?,?,?,?,?,?,?)",
                       (request,scope.org_id,scope.event_id,self.attendees[scope.event_id],self.actor,"export-review",when,state))
        return request
    def queue(self,scope=None):
        scope=scope or self.scope
        before=self.store.connection.total_changes
        result=PrivacyReview(self.desk).queue("synthetic",scope)
        self.assertEqual(self.store.connection.total_changes,before)
        self.desk.require.assert_called_with("synthetic",scope,ACTION,scope.event_id,"registration")
        self.desk.audit.assert_called_with(self.store.connection,self.principal,scope,ACTION,scope.event_id,outcome="allowed")
        return result
    def test_pending_not_hidden_by_reviewed_history(self):
        for n in range(1,102):self.request(n,"reviewed")
        pending=self.request(200,"pending",CUTOFF)
        v=self.queue()
        self.assertEqual(v["requests"][0]["request_id"],pending)
        self.assertEqual(len(v["requests"]),100);self.assertTrue(v["truncated"])
    def test_pending_oldest_first_and_exact_ties(self):
        reviewed=self.request(1,"reviewed")
        late=self.request(2,"pending",CUTOFF)
        b=self.request(4,"pending");a=self.request(3,"pending")
        self.assertEqual([r["request_id"] for r in self.queue()["requests"]],[a,b,late,reviewed])
    def test_exact_bound_and_independent_scope(self):
        for n in range(1,101):self.request(n,"pending")
        other=self.request(201,"pending",scope=self.other)
        v=self.queue();self.assertEqual(len(v["requests"]),100);self.assertFalse(v["truncated"])
        self.assertEqual([r["request_id"] for r in self.queue(self.other)["requests"]],[other])
    def test_due_selection_and_as_of_share_one_time(self):
        with self.store.transaction() as db:
            db.execute("UPDATE attendees SET retention_review_at=? WHERE id=?",(AFTER,self.attendees[self.scope.event_id]))
        self.desk.now.side_effect=[EPOCH,EPOCH+1]
        v=self.queue();self.assertEqual(v["retention_due"],[])
        self.assertEqual(v["as_of"],CUTOFF)
        self.assertEqual(self.desk.now.call_count,1)
    def test_exact_retention_boundary(self):
        v=self.queue()
        self.assertEqual(v["retention_due"],[{"attendee_id":self.attendees[self.scope.event_id],"review_at":CUTOFF}])
        self.assertEqual(v["as_of"],CUTOFF)
        self.assertEqual(v["requests"],[]);self.assertFalse(v["truncated"])

if __name__=="__main__":unittest.main()
