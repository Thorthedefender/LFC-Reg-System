"""Owning internal recorded-admission observations; no exposed authority.

The historical lane dashboard measured check-in volume. This projection uses
only Registration's committed scan rows. Offline confirmations are separately
identified by owning sync receipts; no actual arrival time, queue size or
lane identity is inferred. An authorized provider must enforce its own scope
before exposing this internal report.
"""
from datetime import timedelta
from lfc_foundation.values import format_timestamp,parse_timestamp
from ..domain import DomainError,EventScope

# UTC windows use [start, as_of]; the preceding five-minute comparison is
# [as_of-6 minutes, as_of-1 minute), with no overlapping current observation.
_WINDOWS=("all","last_60m","last_5m","last_1m","preceding_5m")
_FIELDS=("recorded_rows","confirmed_rows","unique_confirmed_badges",
         "direct_confirmed_badges","reconciled_confirmed_badges","duplicate_rows",
         "rejected_rows","unclassified_rows")

_SQL="""
WITH windows(name,starts,ends,upper_exclusive) AS (
    VALUES ('all',NULL,?,0),('last_60m',?,?,0),('last_5m',?,?,0),
           ('last_1m',?,?,0),('preceding_5m',?,?,1)
), scoped AS (
    SELECT s.id,s.scanned_at,s.result,s.badge_id,
           CASE WHEN s.result='confirmed' AND b.id IS NOT NULL AND
                     b.org_id=s.org_id AND b.event_id=s.event_id
                THEN CASE WHEN r.operation_id IS NULL THEN 'direct'
                          WHEN r.status='confirmed' AND r.code='CONFIRMED' AND
                               d.org_id=s.org_id AND d.event_id=s.event_id AND d.actor_id=s.actor_id
                          THEN 'reconciled' ELSE 'unclassified' END
                WHEN s.result='already-confirmed' THEN 'duplicate'
                WHEN s.result IN ('invalid','revoked-or-unknown','not-admissible') THEN 'rejected'
                ELSE 'unclassified' END AS category
    FROM badge_scans s
    LEFT JOIN badges b ON b.id=s.badge_id
    LEFT JOIN offline_sync_results r ON r.operation_id=s.id
    LEFT JOIN offline_leases l ON l.id=r.lease_id
    LEFT JOIN offline_devices d ON d.id=l.device_id
    WHERE s.org_id=? AND s.event_id=? AND s.scanned_at<=?
      AND substr(s.scanned_at,1,4)!='0000'
      AND strftime('%Y-%m-%dT%H:%M:%fZ',s.scanned_at,'+0 seconds')=s.scanned_at
)
SELECT w.name,COUNT(s.id),
       COUNT(CASE WHEN s.category IN ('direct','reconciled') THEN 1 END),
       COUNT(DISTINCT CASE WHEN s.category IN ('direct','reconciled') THEN s.badge_id END),
       COUNT(DISTINCT CASE WHEN s.category='direct' THEN s.badge_id END),
       COUNT(DISTINCT CASE WHEN s.category='reconciled' THEN s.badge_id END),
       COUNT(CASE WHEN s.category='duplicate' THEN 1 END),
       COUNT(CASE WHEN s.category='rejected' THEN 1 END),
       COUNT(CASE WHEN s.category='unclassified' THEN 1 END)
FROM windows w LEFT JOIN scoped s
    ON (w.starts IS NULL OR s.scanned_at>=w.starts)
    AND (s.scanned_at<w.ends OR (w.upper_exclusive=0 AND s.scanned_at=w.ends))
GROUP BY w.name
"""


def admission_metrics(db,scope,as_of):
    """Return aggregate-only metrics inside the caller's owning read transaction.

    The same independently observed UTC cutoff applies to every window. This
    function neither authenticates callers nor adds a public/provider route.
    """
    if type(scope) is not EventScope:raise DomainError("INVALID_SCOPE")
    try:
        at=parse_timestamp(as_of)
        cuts={n:format_timestamp(at-timedelta(minutes=n)) for n in (1,5,6,60)}
    except (ValueError,OverflowError) as exc:
        raise DomainError("INVALID_REPORT_TIME") from exc
    if db.execute("SELECT 1 FROM event_refs WHERE org_id=? AND event_id=?",
                  (scope.org_id,scope.event_id)).fetchone() is None:
        raise DomainError("EVENT_NOT_FOUND")
    rows=db.execute(_SQL,(as_of,cuts[60],as_of,cuts[5],as_of,cuts[1],as_of,cuts[6],cuts[1],
                          scope.org_id,scope.event_id,as_of)).fetchall()
    windows={name:dict(zip(_FIELDS,values)) for name,*values in rows}
    if set(windows)!=set(_WINDOWS):raise DomainError("REPORT_INTEGRITY")
    ordered={name:windows[name] for name in _WINDOWS}
    invalid_time=db.execute("SELECT COUNT(*) FROM badge_scans WHERE org_id=? AND event_id=? "
                            "AND (substr(scanned_at,1,4)='0000' OR strftime('%Y-%m-%dT%H:%M:%fZ',scanned_at,'+0 seconds') IS NULL OR "
                            "strftime('%Y-%m-%dT%H:%M:%fZ',scanned_at,'+0 seconds')!=scanned_at)",
                            (scope.org_id,scope.event_id)).fetchone()[0]
    integrity=invalid_time==0 and all(v["unclassified_rows"]==0 and
                 v["confirmed_rows"]==v["unique_confirmed_badges"] for v in windows.values())
    current=windows["last_1m"]["direct_confirmed_badges"]
    prior=windows["preceding_5m"]["direct_confirmed_badges"]
    # Compare against an independent, nonoverlapping five-minute baseline.
    # Small baselines cannot establish elevated rate. Reconciled offline
    # admission records cannot create a direct-recording surge.
    if not integrity:status="unavailable"
    elif prior<5:status="insufficient-baseline"
    else:status="elevated" if current>=10 and current*5>prior*2 else "not-elevated"
    return {"as_of":as_of,"scope":{"org_id":scope.org_id,"event_id":scope.event_id},
            "windows":ordered,"record_integrity":integrity,"unknown_time_rows":invalid_time,
            "direct_recording_rate":{"status":status,"current_1m":current,
                                     "preceding_5m":prior},
            "lane_breakdown_available":False,"arrival_time_verified":False}
