"""Fresh Linux child per arm / matched workload. Public wheel only, loopback fixtures."""
import contextlib, ctypes, gc, hashlib, importlib.util, json, math, os, resource, socket, subprocess, sys, sysconfig, time
from importlib.machinery import EXTENSION_SUFFIXES
from importlib.metadata import version as distribution_version
from pathlib import Path
import trishul_snmp_rust as snmp

KIT=Path(__file__).resolve().parent
LOOP="127.0.0.1"; COMM="release-fixture"
OID=("1.3.6.1.2.1.1.1.0","1.3.6.1.2.1.1.5.0")
def module_at(name):
    p=KIT/(name+".py")
    spec=importlib.util.spec_from_file_location("probe_"+name,p)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    return m
F=module_at("python_local_fixture")
assert OID==F.OID and COMM.encode()==F.COMM
assert not sys.flags.optimize, "assertions must be active"

def locate():
    paths={Path(v.__file__).resolve() for k,v in list(sys.modules.items())
           if (k=="trishul_snmp_rust" or k.startswith("trishul_snmp_rust."))
           and getattr(v,"__file__",None) and any(v.__file__.endswith(s) for s in EXTENSION_SUFFIXES)}
    assert len(paths)==1,paths
    native=paths.pop()
    assert native.is_relative_to(Path(sysconfig.get_path("platlib")).resolve()) and sys.prefix!=sys.base_prefix
    assert distribution_version("trishul-snmp-rust")==snmp.__version__ and snmp.__version__ in ("0.2.4","0.2.5")
    lib=ctypes.CDLL(str(native))
    counting=hasattr(lib,"c35_calibrate")
    assert counting==(Path(sys.prefix).name=="py-count")
    if counting:
        lib.c35_calibrate.argtypes=[];lib.c35_calibrate.restype=ctypes.c_int
        lib.c35_start.argtypes=[];lib.c35_start.restype=None
        lib.c35_stop.argtypes=[ctypes.POINTER(ctypes.c_size_t)];lib.c35_stop.restype=None
        assert lib.c35_calibrate()==1,"known one-call 1024-byte native allocation calibration failed"
    return native,lib if counting else None

@contextlib.contextmanager
def server(n,mode="ok"):
    proc=subprocess.Popen([sys.executable,"-I",str(KIT/"python_local_fixture.py"),str(n),mode],
                          stdout=subprocess.PIPE,text=True)
    try:
        import select
        assert select.select([proc.stdout],[],[],15)[0],"fixture startup timeout"
        info=json.loads(proc.stdout.readline()); assert len(set(info["ports"]))==n
        yield info
    finally:
        proc.terminate();proc.wait(timeout=10)
def snap(info):
    with socket.create_connection((LOOP,info["control"]),timeout=5) as s:
        with s.makefile("rb") as f: return json.load(f)
def make_client(info): return snmp.V2cClient(LOOP,port=info["ports"][0],community=COMM,timeout=2.0,retries=0)
def drain(s):
    s.setblocking(False); observed=[]
    while True:
        try: data,peer=s.recvfrom(65535)
        except BlockingIOError: break
        assert peer[0]==LOOP
        _,keys=F.parse(data);observed.append(keys)
    return observed
def contract():
    out={}
    pattern=[1,0,1]
    for mode in ("ok","genErr","short"):
        with server(1,mode) as info, make_client(info) as c:
            assert c.get_many([])==[]
            assert c.get_many([OID[k] for k in pattern])==[(OID[k],F.value(0,k)) for k in pattern]
            row=snap(info)
            assert row["counts"]==([1,1,0] if mode=="ok" else [4,4,0]),row
            assert row["first"][0]==[0,pattern]
            assert sorted(x[1] for x in row["first"][1:])==([] if mode=="ok" else [[0],[1],[1]])
            out[mode]={"requests":row["counts"][0],"batch_widths":[len(k) for _,k in row["first"]]}
    for case in ("timeout","mixed-invalid"):
        oids=[OID[k] for k in pattern] if case=="timeout" else [OID[0],OID[1],"not-an-oid"]
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
            sock.bind((LOOP,0))
            try:
                with snmp.V2cClient(LOOP,port=sock.getsockname()[1],community=COMM,timeout=.1,retries=0) as c:
                    c.get_many(oids)
            except (TimeoutError,ValueError) as exc:
                err=type(exc).__name__
            else: raise AssertionError("expected typed failure")
            req=drain(sock)
        assert err==("TimeoutError" if case=="timeout" else "ValueError"),(case,err)
        if case=="timeout":
            assert req and req[0]==pattern
            assert all(len(k)==1 and k[0] in (0,1) for k in req[1:]) and len(req)<=4
            if snmp.__version__=="0.2.5": assert req==[pattern],req
        else:
            assert len(req)<=2 and all(len(k)==1 and k[0] in (0,1) for k in req)
            if snmp.__version__=="0.2.5": assert not req,req
        out[case]={"error":err,"requests":len(req),"batch_widths":[len(k) for k in req]}
    return out
def percentile(sorted_samples,p):
    return sorted_samples[math.ceil(len(sorted_samples)*p)-1]
def observed(panel,n,meter):
    assert n>0 and panel in ("get-many","poll-one","poll-64","decode-text","decode-mixed","decode-none")
    clk=time.perf_counter_ns; counts=(ctypes.c_size_t*4)(); sums=[0]*4
    meta={"panel":panel,"validated":0,"errors":0,"version":snmp.__version__,"counting":meter is not None,
          "client_affinity":sorted(os.sched_getaffinity(0)),"kernel_drops":None,"transport_drops":None}
    times=[]; gc.collect()
    with contextlib.ExitStack() as stack:
        if panel.startswith("decode-"):
            fmt=module_at("python_format_fixture")
            group={"decode-none":"no-text","decode-mixed":"mixed","decode-text":"text"}[panel]
            packet,expected=fmt.fixture(group,1000)
            def invoke(): return snmp.decode_v2c(packet)
            first=invoke(); fmt.check(first,expected)
            other,other_expected=fmt.fixture("mixed",20,start=1); fmt.check(snmp.decode_v2c(other),other_expected);fmt.check(first,expected)
            del first
            def verify(result):
                assert result["varbinds"]==expected and result["request_id"]==37
            width=1000; warm=32; wire_step=0
            meta.update(wire_sha256=hashlib.sha256(packet).hexdigest(),packet_bytes=len(packet),
                        shape="one decode call; units=returned rows",expected_value_classes_checked=True)
        else:
            width=64 if panel=="poll-64" else 1
            info=stack.enter_context(server(width));meta["server_affinity"]=info["affinity"]
            if panel=="get-many":
                client=stack.enter_context(make_client(info));pat=[1,0,1]
                ids=[OID[k] for k in pat];expected=[(OID[k],F.value(0,k)) for k in pat]
                def invoke():return client.get_many(ids)
                width=3;wire_step=1;meta["shape"]="one successful 3-OID GET batch; units=returned varbinds"
            else:
                poller=stack.enter_context(snmp.SharedPoller(bind_addr=LOOP+":0",timeout=2.,retries=0,max_concurrency=32))
                targets=[(LOOP,info["ports"][i],COMM,OID[i%2]) for i in reversed(range(width))]
                expected=[(OID[i%2],F.value(i,i%2)) for i in reversed(range(width))]
                def invoke():return poller.poll_v2c(targets)
                wire_step=width;meta["shape"]="one poll_v2c batch; units=targets"
            def verify(result):
                assert type(result) is list and result==expected
            warm=128
        for _ in range(warm):verify(invoke())
        if wire_step: before=snap(info)["counts"]
        if meter:
            meter.c35_start();meter.c35_stop(counts)
            assert list(counts)==[0,0,0,0],"allocation window not empty"
        loop_start=clk()
        for _ in range(n):
            if meter:
                meter.c35_start()
                try: result=invoke()
                finally: meter.c35_stop(counts)
                for i in range(4):sums[i]+=counts[i]
            else:
                t=clk();result=invoke();times.append(clk()-t)
            verify(result);del result
        wall=clk()-loop_start
        meta.update(validated=n,wall_ns=wall,units_per_sample=width,warmup=warm)
        if wire_step:
            after=snap(info)["counts"];diff=[b-a for a,b in zip(before,after)]
            assert diff==[n*wire_step,n*wire_step,0],diff
            meta.update(wire_received=diff[0],wire_sent=diff[1],wire_invalid=diff[2])
        else:
            fmt.check(invoke(),expected);meta.update(wire_received=None,wire_sent=None,wire_invalid=None)
    if meter:
        meta.update(dict(zip(("allocations","requested_bytes","reallocs","reallocated_bytes"),sums)))
        meta.update(calibration="one Rust allocation, 1024 bytes; separate counting-only wheel",
                    p50_ns=None,p95_ns=None,p99_ns=None)
    else:
        ordered=sorted(times)
        meta.update(active_call_ns=sum(times),p50_ns=percentile(ordered,.5),p95_ns=percentile(ordered,.95),p99_ns=percentile(ordered,.99),
                    allocations=None,requested_bytes=None,reallocs=None,reallocated_bytes=None)
    meta.update(rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return meta
def main():
    panel,n=sys.argv[1:];native,meter=locate()
    if panel=="identify":
        row={"version":snmp.__version__,"counting":meter is not None,"native_path":str(native),
             "native_sha256":hashlib.sha256(native.read_bytes()).hexdigest(),"python":sys.version}
    elif panel=="contract":
        row={"version":snmp.__version__,"panel":"contract","checks":contract(),"no_speed_ratio":True}
    else:row=observed(panel,int(n),meter)
    print(json.dumps(row,separators=(",",":")),flush=True)
if __name__=="__main__":main()
