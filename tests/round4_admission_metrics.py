"""Historical throughput concept against actual migrated TEST owning schema."""
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from lfc_foundation.data import LocalStore,StoreConfig
from lfc_foundation.values import new_id,parse_timestamp,format_timestamp
from reg_system.domain import DomainError,EventScope,migrate
from reg_system.reporting.admissions import admission_metrics
from reg_system.reporting.admission_report import AdmissionReport

NOW="2027-01-15T08:00:00.000Z"
START="2027-01-01T00:00:00.000Z"
END="2027-12-01T00:00:00.000Z"

def at(seconds):
    return format_timestamp(parse_timestamp(NOW)+timedelta(seconds=seconds))

class AdmissionMetricsTest(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.store=LocalStore(StoreConfig(Path(temp.name)/"reg","LFC-Reg-System","test"))
        self.addCleanup(self.store.close)
        self.assertEqual(migrate(self.store)["applied"],list(range(1,15)))
        org=new_id()
        self.scope,self.other,self.other_org=EventScope(org,new_id()),EventScope(org,new_id()),EventScope(new_id(),new_id())
        self.actor,self.operator=new_id(),new_id()
        self.badges={};self.lease={}
        with self.store.transaction() as db:
            db.execute("INSERT INTO attendee_accounts VALUES(?,?,?,?,?,?)",(self.actor,"fixture","fixture","active",0,0))
            for scope in (self.scope,self.other,self.other_org):
                org,event=scope.org_id,scope.event_id
                db.execute("INSERT INTO event_refs VALUES(?,?,?,?,?,?,?,?,?)",(event,org,"Synthetic event",START,END,"published",1,"1.0.0",START))
                pool,tier=new_id(),new_id()
                db.execute("INSERT INTO ticket_pools VALUES(?,?,?,?,?)",(pool,org,event,"Synthetic pool",100))
                db.execute("INSERT INTO ticket_tiers VALUES(?,?,?,?,?,?,?,?,?)",(tier,org,event,pool,"Synthetic tier",0,START,END,"verified-attendee"))
                db.execute("INSERT INTO fee_policies VALUES(?,?,?,?,?)",(org,event,1,0,0))
                self.badges[scope]=[]
                for _ in range(5):
                    hold,cart,order=new_id(),new_id(),new_id()
                    db.execute("INSERT INTO ticket_holds VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (hold,org,event,self.actor,tier,pool,10,None,None,0,0,0,END,"held"))
                    db.execute("INSERT INTO carts VALUES(?,?,?,?,?)",(cart,org,event,self.actor,"checked-out"))
                    db.execute("INSERT INTO reg_orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (order,cart,org,event,self.actor,0,0,0,0,0,1,END,"confirmed",START))
                    db.execute("INSERT INTO order_lines VALUES(?,?,?,?,?,?,?,?,?)",(order,hold,tier,pool,10,None,0,0,0))
                    for slot in range(1,11):
                        badge=new_id();self.badges[scope].append(badge)
                        db.execute("INSERT INTO badges VALUES(?,?,?,?,?,?,?,?,?)",
                                   (badge,org,event,order,hold,slot,self.actor,1,None))
                device,lease=new_id(),new_id();self.lease[scope]=lease
                db.execute("INSERT INTO offline_devices VALUES(?,?,?,?,?)",(device,self.operator,org,event,1))
                db.execute("INSERT INTO offline_leases VALUES(?,?,?,?,?)",(lease,device,1,300,0))

    def scan(self,seconds,index=None,*,result="confirmed",scope=None,offline=False,foreign_receipt=False,badge_scope=None):
        scope=scope or self.scope;badge=None if index is None else self.badges[badge_scope or scope][index]
        scan=new_id()
        with self.store.transaction() as db:
            if result=="confirmed" and badge is not None:
                db.execute("UPDATE badges SET checked_in_at=? WHERE id=? AND checked_in_at IS NULL",(at(seconds),badge))
            db.execute("INSERT INTO badge_scans VALUES(?,?,?,?,?,?,?,?)",
                       (scan,scope.org_id,scope.event_id,self.operator,badge,"0"*64,at(seconds),result))
            if offline or foreign_receipt:
                db.execute("INSERT INTO offline_sync_results VALUES(?,?,?,?,?,?)",
                           (scan,self.lease[self.other if foreign_receipt else scope],"1"*64,"confirmed","CONFIRMED",3))
        return scan

    def metrics(self,scope=None,cutoff=NOW):
        before=self.store.connection.total_changes
        with self.store.transaction() as db:result=admission_metrics(db,scope or self.scope,cutoff)
        self.assertEqual(self.store.connection.total_changes,before)
        return result

    def test_empty_observation_is_not_missing_scope(self):
        result=self.metrics()
        self.assertEqual(result["as_of"],NOW)
        self.assertTrue(result["record_integrity"])
        self.assertEqual(result["direct_recording_rate"]["status"],"insufficient-baseline")
        self.assertTrue(all(not any(w.values()) for w in result["windows"].values()))
        with self.store.transaction() as db:
            with self.assertRaisesRegex(DomainError,"EVENT_NOT_FOUND"):
                admission_metrics(db,EventScope(new_id(),self.scope.event_id),NOW)

    def test_exact_cutoffs_and_scope(self):
        for i,offset in enumerate((-3601,-3600,-361,-360,-301,-300,-61,-60,0,1)):
            self.scan(offset,i)
        self.scan(0,0,scope=self.other);self.scan(0,0,scope=self.other_org)
        result=self.metrics();w=result["windows"]
        self.assertEqual({name:row["unique_confirmed_badges"] for name,row in w.items()},
                         {"all":9,"last_60m":8,"last_5m":4,"last_1m":2,"preceding_5m":4})
        self.assertEqual(self.metrics(self.other)["windows"]["all"]["unique_confirmed_badges"],1)
        self.assertEqual(self.metrics(self.other_org)["windows"]["all"]["unique_confirmed_badges"],1)

    def test_duplicates_rejections_reconciliation_and_privacy(self):
        self.scan(-30,0);self.scan(-20,0,result="already-confirmed")
        self.scan(-10,1,offline=True);self.scan(0,result="invalid")
        self.scan(0,result="revoked-or-unknown");self.scan(0,result="not-admissible")
        v=self.metrics();w=v["windows"]["last_1m"]
        self.assertEqual(w,{"recorded_rows":6,"confirmed_rows":2,"unique_confirmed_badges":2,
                            "direct_confirmed_badges":1,"reconciled_confirmed_badges":1,
                            "duplicate_rows":1,"rejected_rows":3,"unclassified_rows":0})
        self.assertFalse(v["lane_breakdown_available"]);self.assertFalse(v["arrival_time_verified"])
        self.assertNotIn(self.actor,str(v));self.assertNotIn(self.operator,str(v));self.assertNotIn(self.badges[self.scope][0],str(v))

    def test_direct_rate_separate_baseline_and_offline_batches(self):
        for i in range(5):self.scan(-120,i)
        for i in range(5,15):self.scan(-1,i,offline=True)
        a=self.metrics()["direct_recording_rate"]
        self.assertEqual(a,{"status":"not-elevated","current_1m":0,"preceding_5m":5})
        for i in range(15,25):self.scan(-1,i)
        self.assertEqual(self.metrics()["direct_recording_rate"],
                         {"status":"elevated","current_1m":10,"preceding_5m":5})

    def test_equality_and_minimum_baseline(self):
        for i in range(10):self.scan(-1,i)
        self.assertEqual(self.metrics()["direct_recording_rate"]["status"],"insufficient-baseline")
        for i in range(10,35):self.scan(-61,i)
        self.assertEqual(self.metrics()["direct_recording_rate"],{"status":"not-elevated","current_1m":10,"preceding_5m":25})

    def test_unknown_and_duplicate_confirmation_fail_closed(self):
        self.scan(-61,0);self.scan(-1,0)
        self.scan(-1,1,foreign_receipt=True)
        self.scan(-1,2,badge_scope=self.other)
        self.scan(-1,result="future-unreviewed-result")
        v=self.metrics();w=v["windows"]["all"]
        self.assertEqual((w["confirmed_rows"],w["unique_confirmed_badges"],w["unclassified_rows"]),(2,1,3))
        self.assertFalse(v["record_integrity"])
        self.assertEqual(v["direct_recording_rate"]["status"],"unavailable")

    def test_invalid_recorded_time_is_not_assigned_to_a_window(self):
        for i,invalid in enumerate(("unknown","2027-02-30T12:00:00.000Z",
                                    "2027-01-15T24:00:00.000Z","0000-01-15T08:00:00.000Z")):
            scan=self.scan(0,i)
            with self.store.transaction() as db:
                db.execute("UPDATE badge_scans SET scanned_at=? WHERE id=?",(invalid,scan))
        result=self.metrics()
        self.assertEqual(result["unknown_time_rows"],4)
        self.assertFalse(result["record_integrity"])
        self.assertEqual(result["windows"]["all"]["recorded_rows"],0)
        self.assertEqual(result["direct_recording_rate"]["status"],"unavailable")

    def _authorized_desk(self):
        from lfc_foundation.config import Config
        from lfc_foundation.identity import SyntheticAuthority,TrustPolicy,SubjectBinding
        from lfc_foundation.permissions import Grant
        from reg_system.desk.domain import Desk
        now=int(parse_timestamp(NOW).timestamp())
        self.epoch=now
        clock=lambda:self.epoch
        trust=TrustPolicy("https://staff.synthetic.invalid","lfc-reg-api","staff",staff_acr="urn:lfc:test:mfa")
        issuer=SyntheticAuthority(Config(profile="test"),trust,clock=clock)
        manager,scanner=new_id(),new_id(); manager_actor,scanner_actor=new_id(),new_id()
        bindings={manager:manager_actor,scanner:scanner_actor}
        class Directory:
            def resolve(self,seen,subject):
                return SubjectBinding(bindings[subject],"staff",True) if seen==trust.issuer and subject in bindings else None
        grants=(Grant(manager_actor,"staff",self.scope.org_id,self.scope.event_id,"reg.registration.manage","allow",now+300),
                Grant(scanner_actor,"staff",self.scope.org_id,self.scope.event_id,"reg.badge.checkin","allow",now+300))
        desk=Desk(self.store,trust,issuer,Directory(),grants,clock=clock)
        return AdmissionReport(desk),issuer.issue(manager,"reg.registration.manage").access,issuer.issue(scanner,"reg.badge.checkin").access,manager_actor

    def test_authorized_manager_aggregate_and_audit_only(self):
        report,manager,scanner,actor=self._authorized_desk()
        self.scan(0,0);self.scan(0,0,result="already-confirmed")
        data_before=self.store.connection.execute("SELECT count(*) FROM badge_scans").fetchone()[0]
        audit_before=self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0]
        result=report.summary(manager,self.scope)
        self.assertEqual((result["schema_version"],result["provider"],result["synthetic_only"]),(1,"LFC-Reg-System",True))
        self.assertEqual(result["observation"]["windows"]["all"]["unique_confirmed_badges"],1)
        self.assertEqual(result["observation"]["as_of"],NOW)
        self.assertNotIn(actor,str(result))
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM badge_scans").fetchone()[0],data_before)
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM lfc_audit_v1").fetchone()[0],audit_before+1)
        audit=self.store.connection.execute("SELECT payload FROM lfc_audit_v1").fetchall()
        # Check audit records without exporting any identifiers outside the fixture.
        self.assertTrue(any(b'reg.registration.manage' in bytes(row[0]) and b'allowed' in bytes(row[0]) for row in audit))

    def test_candidate_contract_accepts_actual_payload_and_rejects_extra_or_bad_types(self):
        from copy import deepcopy
        from lfc_foundation.contracts import validate_payload,ContractError
        from lfc_foundation.values import MAX_MINOR
        from reg_system.reporting.admission_report import candidate_operation
        report,manager,_,_=self._authorized_desk()
        self.scan(0,0)
        payload=report.summary(manager,self.scope);operation=candidate_operation()
        self.assertEqual(operation.permissions,("reg.registration.manage",))
        self.assertEqual(operation.security,("staffBearer",))
        validate_payload(operation.request[1],{})
        validate_payload(operation.responses["200"],payload)
        with self.assertRaises(ContractError):validate_payload(operation.request[1],{"scope":self.scope.event_id})
        for field,value in (("schema_version",True),("synthetic_only",False),("actor","private")):
            altered=deepcopy(payload);altered[field]=value
            with self.assertRaises(ContractError):validate_payload(operation.responses["200"],altered)
        for key,value in (("recorded_rows",MAX_MINOR+1),("duplicate_rows",-1),("direct_confirmed_badges",True),("token","private")):
            altered=deepcopy(payload);altered["observation"]["windows"]["all"][key]=value
            with self.assertRaises(ContractError):validate_payload(operation.responses["200"],altered)
        for field in ("lane_breakdown_available","arrival_time_verified"):
            altered=deepcopy(payload);altered["observation"][field]=True
            with self.assertRaises(ContractError):validate_payload(operation.responses["200"],altered)

    def test_invalid_provider_result_never_gets_allowed_audit(self):
        from unittest.mock import patch
        from lfc_foundation.data import DataError
        report,manager,_,_=self._authorized_desk()
        before=self.store.connection.total_changes
        with patch("reg_system.reporting.admission_report.admission_metrics",return_value={"unexpected":"private"}):
            with self.assertRaises(DataError):report.summary(manager,self.scope)
        self.assertEqual(self.store.connection.total_changes,before)

    def test_unauthorized_scanner_cross_event_expiry_and_no_audit(self):
        report,manager,scanner,_=self._authorized_desk()
        before=self.store.connection.total_changes
        for token,scope in ((scanner,self.scope),(manager,self.other),(manager,self.other_org),("not-a-test-token",self.scope)):
            with self.assertRaisesRegex(DomainError,"DESK_DENIED"):report.summary(token,scope)
        self.epoch+=301
        with self.assertRaisesRegex(DomainError,"DESK_DENIED"):report.summary(manager,self.scope)
        self.assertEqual(self.store.connection.total_changes,before)

    def test_invalid_cutoff_denied_and_no_cached_observation(self):
        with self.store.transaction() as db:
            with self.assertRaisesRegex(DomainError,"INVALID_REPORT_TIME"):
                admission_metrics(db,self.scope,"2027-01-15")
        self.assertEqual(self.metrics()["windows"]["all"]["recorded_rows"],0)
        self.scan(0,0)
        self.assertEqual(self.metrics()["windows"]["all"]["recorded_rows"],1)

if __name__=="__main__":unittest.main()
