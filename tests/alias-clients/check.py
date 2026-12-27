#!/usr/bin/env python3
"""Compile analysis inputs only. Exercise both live WPA and standalone snapshot replay."""
import argparse
import json
import pathlib
import re
import subprocess
import tempfile

DECL = """
#include <stddef.h>
extern void free(void *);
extern void *malloc(size_t);
extern long read(int, void *, unsigned long);
extern int puts(const char *);
extern int getchar(void);
extern int printf(const char *, ...);
extern void *memcpy(void *, const void *, size_t);
"""
CASES = {
    "uaf": {
        "after": ("void release(void *p){ free(p); } int main(){char *p=malloc(8); release(p); return *p;}", True),
        "before": ("void release(void *p){ free(p); } int main(){char *p=malloc(8); int v=*p; release(p); return v;}", False),
        "reassign": ("int main(){char *p=malloc(8), *q=p; free(p); p=malloc(8); *p=1; return *q;}", True),
        "distinct": ("int main(){char *p=malloc(8), *q=malloc(8); free(p); return *q;}", False),
        "loop": ("int main(int n,char**v){char *p=malloc(8); int x=0;while(n--){x+=*p;free(p);}return x;}", True),
        "indirect": ("void release(void*p){free(p);} void (*volatile fn)(void*)=release; int main(){char *p=malloc(8);fn(p);return *p;}", True),
        "field": ("struct S{int a,b;}; int main(){struct S*p=malloc(sizeof *p);free(p);return p->b;}", True),
    },
    "taint": {
        "copy": ("void cp(char*d,char*s){memcpy(d,s,8);} int main(){char a[8],b[8];read(0,a,8);cp(b,a);return puts(b);}", True),
        "direct": ("int main(){char a[8]; read(0,a,8);return puts(a);}", True),
        "distinct": ("int main(){char a[8],b[8]={0}; read(0,a,8);return puts(b);}", False),
        "before": ("int main(){char a[8]={0};int n=puts(a);read(0,a,8);return n;}", False),
        "nosource": ("int main(){return puts(\"constant\");}", False),
        "scalar": ("int id(int x){return x+1;} int main(int n,char**v){int x=getchar(); volatile int a=n?id(x):0;return printf(\"%d\",a);}", True),
    }
}

def run(args):
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"{args}\n{result.stderr[-4000:]}\n{result.stdout[-1000:]}")
    return result

def client_metrics(result):
    return json.loads(next(line.removeprefix("CLIENT_METRICS ")
                           for line in result.stderr.splitlines() if line.startswith("CLIENT_METRICS ")))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wpa", required=True)
    ap.add_argument("--llvm-bin", required=True, type=pathlib.Path)
    ap.add_argument("--pta", default="ander", choices=["ander","vfspta"])
    ap.add_argument("--backends", nargs="+", default=["cpu"])
    cfg = ap.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        base = pathlib.Path(folder)
        c, raw, bc, snap, report = (base/name for name in ["case.c","raw.bc","case.bc","snap","report"])
        for client, cases in CASES.items():
            for name,(body,positive) in cases.items():
                c.write_text(DECL + body)
                run([cfg.llvm_bin/"clang","-g","-O0","-Xclang","-disable-O0-optnone","-emit-llvm","-c",c,"-o",raw])
                run([cfg.llvm_bin/"opt","-passes=mem2reg",raw,"-o",bc])
                opts = [cfg.wpa,f"-alias-client={client}",f"-client-report={report}"]
                live = run(opts + ["-client-verify",f"-{cfg.pta}",f"-client-save={snap}",bc])
                reference_metrics = client_metrics(live)
                reference = report.read_text()
                records = [json.loads(line) for line in reference.splitlines()]
                assert bool(records) == positive, (client,name,records)
                if client == "uaf":
                    for r in records:
                        for _,to,end in r["uses"]:
                            assert to and -1 <= end < len(r["blocks"])
                            while end >= 0:
                                prev,block,label = r["blocks"][end]
                                assert -1 <= prev < end and block >= 0 and label
                                end = prev
                else:
                    assert all(r["path"][0] == r["from"] and r["path"][-1] == r["to"] for r in records)
                for backend in cfg.backends:
                    for tile in [1,7]:
                        args = opts + [f"-client-backend={backend}",f"-client-tile={tile}"]
                        if backend == "svf":
                            args.extend([f"-{cfg.pta}",bc])
                        else:
                            args.extend(["-client-verify",f"-client-load={snap}"])
                        if backend in ("bitmap","pestrie"):
                            args.append(f"-client-index-cache={base / 'cache'}")
                        parsed = client_metrics(run(args))
                        assert (parsed["cuda_driver_init_s"] > 0) == (backend == "cuda")
                        for field in ("candidates","pairs","hits","reports"):
                            assert parsed[field] == reference_metrics[field], (client,name,backend,tile,field)
                        if tile == 7 and backend in ("bitmap","pestrie"):
                            assert parsed["baseline_index"] in ("loaded","none")
                        assert report.read_text() == reference, (client,name,backend,tile)
                # The explicit -client-save above requests the full two-client model.
                # The ordinary live path builds only the selected checker model.
                split = client_metrics(run(opts + [f"-{cfg.pta}", bc]))
                assert report.read_text() == reference
                for field in ("candidates", "pairs", "hits", "reports"):
                    assert split[field] == reference_metrics[field], (client, name, field)
                if client == "uaf":
                    assert split["sources"] == split["sinks"] == 0
                else:
                    assert split["frees"] == 0
                if name == "reassign":
                    uses = [u for record in records for u in record["uses"]]
                    assert len(uses) == 1 and "/load" in uses[0][1], uses
                print(client,name,len(records),flush=True)
        # Cloned library bodies may change insertion order across fresh WPA processes.
        # Reorder named functions while preserving all instructions and call edges.
        helpers = [
            "void release(char *p){free(p);}",
            "int access_byte(char *p){return *p;}",
            "void input(char *p){read(0,p,8);}",
            "int output(char *p){return puts(p);}",
        ]
        main_body = "int main(){char *p=malloc(8);input(p);int x=output(p);release(p);return x+access_byte(p);}"
        expected = {}
        for sequence in (helpers, list(reversed(helpers))):
            c.write_text(DECL + "\n".join(sequence) + "\n" + main_body)
            run([cfg.llvm_bin/"clang","-O0","-emit-llvm","-c",c,"-o",bc])
            for client in CASES:
                run([cfg.wpa,f"-{cfg.pta}",f"-alias-client={client}",f"-client-report={report}",bc])
                actual = report.read_bytes()
                assert actual and expected.setdefault(client, actual) == actual, (client,"function order")
        print("stable function-order reports", flush=True)
        if "cuda" in cfg.backends:
            batch = run([cfg.wpa, f"-{cfg.pta}", "-alias-client=taint",
                         "-client-backends=cpu,cuda", "-client-repeats=2",
                         f"-client-report-prefix={base / 'batch'}", bc])
            rows = [json.loads(line.removeprefix("CLIENT_METRICS "))
                    for line in batch.stderr.splitlines() if line.startswith("CLIENT_METRICS ")]
            summaries = [json.loads(line.removeprefix("CLIENT_BATCH_METRICS "))
                         for line in batch.stderr.splitlines() if line.startswith("CLIENT_BATCH_METRICS ")]
            assert len(summaries) == 1
            assert 0 < summaries[0]["cuda_driver_init_s"] <= summaries[0]["batch_wall_s"]
            assert [(r["repeat"], r["backend"]) for r in rows] == [
                (1, "cpu"), (1, "cuda"), (2, "cuda"), (2, "cpu")]
            for row in rows:
                assert "cuda_driver_init_s" not in row
                init = row["cuda_init_s"]
                assert 0 <= init <= row["index_s"] <= row["backend_s"] <= row["client_s"]
                assert (init > 0) == (row["backend"] == "cuda")
                assert pathlib.Path(row["report_path"]).read_bytes() == expected["taint"]
            print("repeated CUDA initialization and reports", flush=True)
        if cfg.pta == "vfspta":
            ander_pts = base / "ander.pts"
            vfs_pts = base / "vfs.pts"
            run([cfg.wpa, "-vfspta", f"-write-ander={ander_pts}", f"-write-vfs={vfs_pts}", bc])
            for path in (ander_pts, vfs_pts):
                _, points, _, _ = path.read_bytes().split(b"------\n")
                rows = points.splitlines()
                assert rows and all(re.fullmatch(rb"\d+ -> \{ (?:\d+ )* ?\}", row) for row in rows)
                assert any(row.endswith(b"{  }") for row in rows), path
            for pta in ("ander", "vfspta"):
                read_args = [f"-read-ander={ander_pts}"]
                if pta == "vfspta":
                    read_args.append(f"-read-vfs={vfs_pts}")
                for client in CASES:
                    opts = [cfg.wpa, f"-{pta}", f"-alias-client={client}", f"-client-report={report}"]
                    run(opts + [bc])
                    live = report.read_bytes()
                    run(opts + read_args + [bc])
                    assert live and report.read_bytes() == live, (pta, client, "PTA readback")
            print("paired Andersen and VFS exports", flush=True)
        replay = subprocess.run([cfg.wpa, "-alias-client=uaf", "-client-backend=svf",
                                 f"-client-load={snap}"], capture_output=True, text=True)
        assert replay.returncode and "svf backend requires a live PTA" in replay.stderr
        snap.write_bytes(snap.read_bytes()[:100])
        broken = subprocess.run([cfg.wpa, "-alias-client=uaf", f"-client-load={snap}"],capture_output=True)
        assert broken.returncode != 0, "truncated snapshot was accepted"

if __name__ == "__main__":
    main()
