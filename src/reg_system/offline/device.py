"""Minimal encrypted test cache and pending-only offline scans; no local admission authority."""
import os
import stat
from pathlib import Path
from hashlib import sha256
from lfc_foundation.config import Config
from lfc_foundation.offline import EncryptedQueueStore,OfflineQueue,EnvelopeCipher
from lfc_foundation.values import encode_canonical,decode_canonical
from .bundle import SignedBundle,verify_bundle
from .wire import bundle_wire,bundle_from_wire
from ..domain import DomainError


class DeviceQueue:
    def __init__(self,root:Path,lease,public_key,cache_key,queue_key,*,bundle:SignedBundle|None=None,profile):
        if profile!="test" or not root.is_absolute() or os.name!="posix" or cache_key.reveal_bytes()==queue_key.reveal_bytes():
            raise DomainError("OFFLINE_DEVICE_TEST_ONLY")
        root.mkdir(mode=0o700,exist_ok=True)
        s=root.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_mode&0o077 or s.st_uid!=os.geteuid():raise DomainError("OFFLINE_CACHE_UNSAFE")
        self.lease=lease
        cipher=EnvelopeCipher(cache_key)
        aad=b"LFC-Reg/offline-cache/v1:"+encode_canonical(lease.wire())
        path=root/"dataset.lfc"
        if bundle is not None:
            verified,_=verify_bundle(bundle,public_key)
            if verified!=lease:raise DomainError("OFFLINE_SCOPE_MISMATCH")
            encoded=encode_canonical(bundle_wire(bundle))
            encrypted=cipher.encrypt(encoded,aad)
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as file:file.write(encrypted);file.flush();os.fsync(file.fileno())
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_mode&0o077 or info.st_uid!=os.geteuid() or info.st_size>300000:
                raise DomainError("OFFLINE_CACHE_UNSAFE")
            with os.fdopen(fd,"rb",closefd=False) as file:raw=file.read(300001)
        finally:os.close(fd)
        data=decode_canonical(cipher.decrypt(raw,aad))
        # Old development cache keys remain compatible, new bounded chunks support full dataset.
        signed=(SignedBundle(bytes.fromhex(data["raw"]),bytes.fromhex(data["signature"]))
                if type(data) is dict and set(data)=={"raw","signature"} else bundle_from_wire(data))
        verified,rows=verify_bundle(signed,public_key)
        if verified!=lease:raise DomainError("OFFLINE_SCOPE_MISMATCH")
        self.index={row["token_sha256"]:row for row in rows}
        self.queue=OfflineQueue(EncryptedQueueStore(Config(profile="test"),root,lease,EnvelopeCipher(queue_key)))

    def scan(self,qr,*,now):
        if type(qr) is not str or len(qr)>2048 or not self.lease.active(now):return None
        row=self.index.get(sha256(qr.encode()).hexdigest())
        if not row:return None
        for op in self.queue.snapshot():
            if op.resource_id==row["badge_id"]:
                return op
        return self.queue.enqueue("reg.badge.checkin",row["badge_id"],row["revision"],now=now)
