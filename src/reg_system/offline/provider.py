"""Owning Reg lease enrollment and durable, scope-checked offline admission replay."""
from hashlib import sha256
from datetime import datetime,timezone
from lfc_foundation.values import encode_canonical,new_id,parse_id,parse_timestamp,format_timestamp
from lfc_foundation.offline import DeviceScope,OfflineLease,QueueOperation,SyncOutcome,SyncUnavailable
from lfc_foundation.diagnostic import SqliteAudit,AuditRecord
from ..domain import DomainError,EventScope,RegRepository
from .bundle import sign_bundle

ACTION="reg.badge.checkin"


class OfflineAdmission:
    def __init__(self,store,staff,staff_client,badges,sign_key,*,clock,client="staff"):
        if store.config.profile!="test" or client not in ("staff","android-staff"):raise DomainError("OFFLINE_TEST_REQUIRED")
        self.client=client
        self.store,self.staff,self.staff_client,self.badges,self.key,self.clock=store,staff,staff_client,badges,sign_key,clock
        self.repo=RegRepository(store)

    def now(self):return int(self.clock())
    def timestamp(self):return format_timestamp(datetime.fromtimestamp(self.now(),tz=timezone.utc))

    def _device(self,db,device):
        return db.execute("SELECT d.actor_id,d.org_id,d.event_id,d.active,coalesce(c.client,'staff') FROM offline_devices d LEFT JOIN offline_device_clients c ON c.device_id=d.id WHERE d.id=?",(device,)).fetchone()

    def enroll(self,token,scope,device):
        parse_id(device);p=self.staff.proof(token);self.staff.require(p,scope,scope.event_id,ACTION)
        with self.store.transaction() as db:
            old=self._device(db,device)
            if old:return "enrolled" if old==(p.actor_id,scope.org_id,scope.event_id,1,self.client) else "denied"
            db.execute("INSERT INTO offline_devices VALUES(?,?,?,?,1)",(device,p.actor_id,scope.org_id,scope.event_id))
            db.execute("INSERT INTO offline_device_clients VALUES(?,?)",(device,self.client))
            return "enrolled"

    def issue(self,token,scope,device,ttl):
        p=self.staff.proof(token);self.staff.require(p,scope,scope.event_id,ACTION)
        if type(ttl) is not int or not 1<=ttl<=28800:raise DomainError("OFFLINE_LEASE_INVALID")
        if self._device(self.store.connection,device)!=(p.actor_id,scope.org_id,scope.event_id,1,self.client):raise DomainError("OFFLINE_DEVICE_DENIED")
        if self.repo.refresh_event(scope,self.staff_client,self.timestamp()) not in ("created","refreshed"):
            raise DomainError("OFFLINE_EVENT_UNAVAILABLE")
        with self.store.transaction() as db:
            row=self._device(db,device)
            if row!=(p.actor_id,scope.org_id,scope.event_id,1,self.client):raise DomainError("OFFLINE_DEVICE_DENIED")
            event=db.execute("SELECT starts_at,ends_at,state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            now=self.now()
            if not event or event[2]!="published" or not int(parse_timestamp(event[0]).timestamp())<=now<int(parse_timestamp(event[1]).timestamp()):
                raise DomainError("OFFLINE_EVENT_UNAVAILABLE")
            expires=min(now+ttl,int(parse_timestamp(event[1]).timestamp()))
            lease=OfflineLease(new_id(),DeviceScope(device,p.actor_id,scope.org_id,scope.event_id),now,expires,(ACTION,))
            rows=db.execute("SELECT b.id,b.order_id,b.revision,c.token_sha256 FROM badges b JOIN badge_credentials c ON c.badge_id=b.id AND c.state='active' WHERE b.org_id=? AND b.event_id=? AND b.checked_in_at IS NULL ORDER BY b.id LIMIT 257",(scope.org_id,scope.event_id)).fetchall()
            if len(rows)>256:raise DomainError("OFFLINE_DATASET_LIMIT")
            dataset=[]
            for badge,order,rev,fingerprint in rows:
                if self.badges._eligible(db,scope,order):
                    dataset.append({"badge_id":badge,"revision":rev*2,"token_sha256":fingerprint})
            signed=sign_bundle(lease,dataset,self.key)
            db.execute("INSERT INTO offline_leases VALUES(?,?,?,?,0)",(lease.id,device,now,expires))
            db.executemany("INSERT INTO offline_lease_badges VALUES(?,?,?,?)",((lease.id,r["badge_id"],r["revision"],r["token_sha256"]) for r in dataset))
            return lease,signed

    def revoke(self,token,scope,device):
        p=self.staff.proof(token);self.staff.require(p,scope,scope.event_id,ACTION)
        with self.store.transaction() as db:
            row=self._device(db,device)
            if not row or (row[0],row[1],row[2],row[4])!=(p.actor_id,scope.org_id,scope.event_id,self.client):return "denied"
            changed=db.execute("UPDATE offline_devices SET active=0 WHERE id=? AND actor_id=? AND org_id=? AND event_id=?",(device,p.actor_id,scope.org_id,scope.event_id))
            if changed.rowcount!=1:return "denied"
            db.execute("UPDATE offline_leases SET revoked=1 WHERE device_id=?",(device,))
            return "revoked"

    def sync_adapter(self,token,device):
        return SyncAdapter(self,token,device)


class SyncAdapter:
    def __init__(self,owner,token,device):
        self.owner,self.token,self.device=owner,token,device

    def apply(self,lease:OfflineLease,op:QueueOperation,*,now):
        # Caller-provided time is intentionally ignored by owning provider.
        if type(lease) is not OfflineLease or type(op) is not QueueOperation or op.status!="pending":raise SyncUnavailable()
        owner=self.owner;p=owner.staff.proof(self.token)
        scope=EventScope(lease.scope.organization_id,lease.scope.event_id)
        if (lease.scope.actor_id,lease.scope.device_id)!=(p.actor_id,self.device) or op.action!=ACTION:
            return SyncOutcome(op.id,"rejected","RESOURCE_DENIED",None)
        owner.staff.require(p,scope,op.resource_id,ACTION)
        enrolled=owner._device(owner.store.connection,self.device)
        if not enrolled or (enrolled[0],enrolled[1],enrolled[2],enrolled[4])!=(p.actor_id,scope.org_id,scope.event_id,owner.client):
            return SyncOutcome(op.id,"rejected","RESOURCE_DENIED",None)
        fingerprint=sha256(encode_canonical({"lease":lease.wire(),"operation":op.wire()})).hexdigest()
        # Retry committed acknowledgements under authenticated scope even if the event is now unavailable.
        prior=owner.store.connection.execute("SELECT lease_id,fingerprint,status,code,revision FROM offline_sync_results WHERE operation_id=?",(op.id,)).fetchone()
        if prior:
            if tuple(prior[:2])!=(lease.id,fingerprint):return SyncOutcome(op.id,"rejected","KEY_CONFLICT",None)
            return SyncOutcome(op.id,prior[2],prior[3],prior[4])
        try:
            if owner.repo.refresh_event(scope,owner.staff_client,owner.timestamp()) not in ("created","refreshed"):raise SyncUnavailable()
        except DomainError as exc:raise SyncUnavailable() from exc
        with owner.store.transaction() as db:
            old=db.execute("SELECT lease_id,fingerprint,status,code,revision FROM offline_sync_results WHERE operation_id=?",(op.id,)).fetchone()
            if old:
                if tuple(old[:2])!=(lease.id,fingerprint):return SyncOutcome(op.id,"rejected","KEY_CONFLICT",None)
                return SyncOutcome(op.id,old[2],old[3],old[4])
            row=db.execute("SELECT d.actor_id,d.org_id,d.event_id,d.active,l.device_id,l.issued_at,l.expires_at,l.revoked FROM offline_leases l JOIN offline_devices d ON d.id=l.device_id WHERE l.id=?",(lease.id,)).fetchone()
            if not row or (row[0],row[1],row[2],row[4],row[5],row[6])!=(p.actor_id,scope.org_id,scope.event_id,self.device,lease.issued_at,lease.expires_at):
                return SyncOutcome(op.id,"rejected","RESOURCE_DENIED",None)
            server_now=owner.now()
            status,code,revision="rejected","RESOURCE_DENIED",None
            snapshot=db.execute("SELECT revision,token_sha256 FROM offline_lease_badges WHERE lease_id=? AND badge_id=?",(lease.id,op.resource_id)).fetchone()
            badge=db.execute("SELECT order_id,revision,checked_in_at FROM badges WHERE id=? AND org_id=? AND event_id=?",(op.resource_id,scope.org_id,scope.event_id)).fetchone()
            event=db.execute("SELECT starts_at,ends_at,state FROM event_refs WHERE org_id=? AND event_id=?",(scope.org_id,scope.event_id)).fetchone()
            if not row[3] or row[7]:code="LEASE_REVOKED"
            elif not lease.active(server_now) or not lease.issued_at<=op.created_at<=server_now:code="LEASE_EXPIRED"
            elif snapshot and badge and snapshot[0]==op.expected_revision and event and event[2]=="published" and int(parse_timestamp(event[0]).timestamp())<=op.created_at<int(parse_timestamp(event[1]).timestamp()) and owner.badges._eligible(db,scope,badge[0]):
                current=badge[1]*2+int(badge[2] is not None)
                if current!=op.expected_revision:status,code,revision="conflict","REVISION_CONFLICT",current
                else:
                    active=db.execute("SELECT token_sha256 FROM badge_credentials WHERE badge_id=? AND state='active'",(op.resource_id,)).fetchone()
                    if active==(snapshot[1],):
                        # Re-observe after eligibility/credential reads. The lease
                        # must still be active at the owning sync decision, not
                        # merely when the queued device operation was received.
                        sync_now=owner.now()
                        if not lease.active(sync_now) or not lease.issued_at<=op.created_at<=sync_now:
                            code="LEASE_EXPIRED"
                        else:
                            # All committed records describe this server-side
                            # reconciliation instant, never a claimed arrival.
                            recorded=format_timestamp(datetime.fromtimestamp(sync_now,tz=timezone.utc))
                            db.execute("UPDATE badges SET checked_in_at=? WHERE id=? AND checked_in_at IS NULL",(recorded,op.resource_id))
                            SqliteAudit(db,"LFC-Reg-System").append(AuditRecord(new_id(),"LFC-Reg-System",ACTION,p.actor_id,scope.org_id,scope.event_id,op.resource_id,new_id(),recorded,"committed","DOMAIN_COMMITTED"))
                            db.execute("INSERT INTO badge_scans VALUES(?,?,?,?,?,?,?,?)",(op.id,scope.org_id,scope.event_id,p.actor_id,op.resource_id,snapshot[1],recorded,"confirmed"))
                            status,code,revision="confirmed","CONFIRMED",current+1
            result=SyncOutcome(op.id,status,code,revision)
            db.execute("INSERT INTO offline_sync_results VALUES(?,?,?,?,?,?)",(op.id,lease.id,fingerprint,status,code,revision))
            return result
