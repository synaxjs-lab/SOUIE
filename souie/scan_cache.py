"""Bounded memory-only reuse of static results, never source or file mtimes."""
from collections import OrderedDict
import hashlib
import json

class ScanCache:
    def __init__(self,max_entries=1600,max_bytes=8*1024**2):
        self.max_entries=max_entries
        self.max_bytes=max_bytes
        self._data=OrderedDict()
        self.bytes=0

    def clear(self):
        self._data.clear()
        self.bytes=0

    def info(self):
        return {"entries":len(self._data),"bytes":self.bytes,"max_entries":self.max_entries,"max_bytes":self.max_bytes}

    @staticmethod
    def key(path,relative,mode,engine_version,content_hash):
        # Absolute project identity is hashed; source is never stored.
        return hashlib.sha256(json.dumps([str(path),relative,mode,engine_version,content_hash],ensure_ascii=True,separators=(",",":")).encode()).digest()

    def get(self,key):
        value=self._data.get(key)
        if value is None:return None
        self._data.move_to_end(key)
        # JSON round-trip returns isolated objects so report edits cannot poison cache.
        return json.loads(value)

    def put(self,key,result):
        if self.max_entries<=0 or self.max_bytes<=0:return
        data=json.dumps(result,ensure_ascii=True,separators=(",",":")).encode()
        # Oversized entries are deliberately not retained.
        if len(data)>min(self.max_bytes,256*1024):return
        old=self._data.pop(key,None)
        if old is not None:self.bytes-=len(old)
        self._data[key]=data;self.bytes+=len(data)
        while len(self._data)>self.max_entries or self.bytes>self.max_bytes:
            _,v=self._data.popitem(last=False);self.bytes-=len(v)
