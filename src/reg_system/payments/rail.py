"""Persistent isolated synthetic rail fixture; no network or real funds/cards."""
from hashlib import sha256
from pathlib import Path
import os
import sqlite3
import stat
from lfc_foundation.values import encode_canonical,new_id,parse_id,Money
from lfc_foundation.security import SecretValue
from .events import SignedEvent,sign
from ..domain import DomainError


class RailUnknown(RuntimeError):
    """Synthetic response not known; retry exact request."""


class SyntheticRail:
    def __init__(self,root:Path,key:SecretValue,*,profile):
        if profile!="test" or not root.is_absolute() or os.name!="posix" or type(key) is not SecretValue or len(key.reveal_bytes())!=32:
            raise DomainError("SYNTHETIC_RAIL_ONLY")
        root.mkdir(mode=0o700,exist_ok=True)
        s=root.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_mode&0o077 or s.st_uid!=os.geteuid():raise DomainError("RAIL_STORE_UNSAFE")
        self.path=root/"synthetic-rail.sqlite3";self.key=key
        try:
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
        except FileExistsError:pass
        s=self.path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_mode&0o077 or s.st_uid!=os.geteuid():raise DomainError("RAIL_STORE_UNSAFE")
        db=self._connect()
        try:
            db.execute("CREATE TABLE IF NOT EXISTS rail_payments(id TEXT PRIMARY KEY, org TEXT,event TEXT,order_id TEXT UNIQUE,captured INTEGER,refunded INTEGER,sequence INTEGER,state TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS rail_requests(id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, body BLOB NOT NULL, signature BLOB NOT NULL)")
            db.commit()
        finally:db.close()

    def _connect(self):
        return sqlite3.connect(self.path,timeout=3)

    def submit(self,request,*,fault="approve"):
        fields={"request_id","payment_id","org_id","event_id","order_id","sequence","kind","amount_minor","currency"}
        if type(request) is not dict or set(request)!=fields or fault not in ("approve","before","after","decline"):
            raise DomainError("INVALID_SYNTHETIC_REQUEST")
        for k in ("request_id","payment_id","org_id","event_id","order_id"):parse_id(request[k])
        money=Money(request["amount_minor"],request["currency"])
        if money.amount_minor<=0 or money.currency!="USD" or request["kind"] not in ("capture","refund") or type(request["sequence"]) is not int or request["sequence"]<1:
            raise DomainError("INVALID_SYNTHETIC_REQUEST")
        fingerprint=sha256(encode_canonical(request)).hexdigest()
        db=self._connect()
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                old=db.execute("SELECT fingerprint,body,signature FROM rail_requests WHERE id=?",(request["request_id"],)).fetchone()
                if old:
                    if old[0]!=fingerprint:raise DomainError("SYNTHETIC_REQUEST_CONFLICT")
                    return SignedEvent(old[1],old[2])
                if fault=="before":raise RailUnknown("Synthetic outcome unknown.")
                row=db.execute("SELECT org,event,order_id,captured,refunded,sequence,state FROM rail_payments WHERE id=?",(request["payment_id"],)).fetchone()
                scope=(request["org_id"],request["event_id"],request["order_id"])
                kind=request["kind"];amount=money.amount_minor
                if kind=="capture":
                    if row or request["sequence"]!=1 or db.execute("SELECT 1 FROM rail_payments WHERE order_id=?",(request["order_id"],)).fetchone():
                        raise DomainError("SYNTHETIC_STATE_CONFLICT")
                    if fault=="decline":kind="decline";amount=0
                    db.execute("INSERT INTO rail_payments VALUES(?,?,?,?,?,?,?,?)",
                               (request["payment_id"],*scope,amount,0,1,"declined" if kind=="decline" else "captured"))
                else:
                    if fault=="decline" or not row or tuple(row[:3])!=scope or row[6]!="captured" or request["sequence"]!=row[5]+1 or amount>row[3]-row[4]:
                        raise DomainError("SYNTHETIC_REFUND_CONFLICT")
                    refunded=row[4]+amount
                    db.execute("UPDATE rail_payments SET refunded=?,sequence=?,state=? WHERE id=?",(refunded,request["sequence"],"refunded" if refunded==row[3] else "captured",request["payment_id"]))
                event={"schema_version":1,"profile":"test","id":new_id(),**request,"kind":kind,"amount_minor":amount}
                signed=sign(event,self.key)
                db.execute("INSERT INTO rail_requests VALUES(?,?,?,?)",(request["request_id"],fingerprint,signed.body,signed.signature))
            if fault=="after":raise RailUnknown("Synthetic response lost after durable mutation.")
            return signed
        finally:db.close()

    def lookup(self,request_id):
        parse_id(request_id)
        db=self._connect()
        try:
            row=db.execute("SELECT body,signature FROM rail_requests WHERE id=?",(request_id,)).fetchone()
            return SignedEvent(*row) if row else None
        finally:db.close()

    def events(self):
        db=self._connect()
        try:return tuple(SignedEvent(*row) for row in db.execute("SELECT body,signature FROM rail_requests ORDER BY rowid"))
        finally:db.close()
