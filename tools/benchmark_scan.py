"""Repeatable cold/warm test on synthetic, inert local source only."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
import statistics
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from souie.engine import scan
from souie.scan_cache import ScanCache

def main():
    with TemporaryDirectory(prefix="souie-benchmark-") as d:
        root=Path(d)
        # Hundreds of ordinary AST/token statements; no input ever executed.
        for i in range(300):
            suffix=".py" if i%2 else ".ts"
            body="".join((f"def item_{j}(value):\n    return value + {j}\n" if suffix==".py" else f"export function item{j}(v:number) {{ return v + {j}; }}\n") for j in range(60))
            (root/f"fixture_{i:03d}{suffix}").write_text(body)
        cache=ScanCache();cold=[];warm=[]
        for _ in range(3):
            cache.clear();t=perf_counter();a=scan(root,cache=cache);cold.append((perf_counter()-t)*1000)
            t=perf_counter();b=scan(root,cache=cache);warm.append((perf_counter()-t)*1000)
            assert {k:a[k] for k in ("score","coverage","findings","controls","frameworks")}=={k:b[k] for k in ("score","coverage","findings","controls","frameworks")}
            assert b["stats"]["performance"]["cache_hits"]==300
        print("Synthetic 300-file benchmark; median of 3, authoring Linux environment.")
        print("Cold %.1f ms | Warm %.1f ms | Reused 300 syntax results per warm scan" % (statistics.median(cold),statistics.median(warm)))
        print("Cache payload bytes:",cache.info()["bytes"])
        print("Not a hardware guarantee. All sources were read/hashed again; no source was executed.")
if __name__=="__main__":main()
