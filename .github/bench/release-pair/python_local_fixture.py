"""Restricted, version-neutral local GET echo fixture, not a deployable SNMP agent."""
import json, os, selectors, socket, sys
LOOP="127.0.0.1"
COMM=b"release-fixture"
OID=("1.3.6.1.2.1.1.1.0","1.3.6.1.2.1.1.5.0")
def tlv(t,b):
    n=len(b)
    length=n.to_bytes(max(1,(n.bit_length()+7)//8),"big")
    return bytes([t])+(bytes([n]) if n<128 else bytes([128+len(length)])+length)+b
OE=tuple(tlv(6, bytes((43,6,1,2,1,1,k,0))) for k in (1,5))
def items(b):
    i=0
    while i<len(b):
        t,n=b[i:i+2]; i+=2
        if n>=128:
            m=n-128; assert 1<=m<=4 and i+m<=len(b)
            n=int.from_bytes(b[i:i+m],"big"); i+=m
        assert i+n<=len(b)
        yield t,b[i:i+n]
        i+=n
def parse(b):
    (outer,body),=items(b); assert outer==48
    (v,vr),(k,com),(pt,pdu)=items(body)
    assert (v,vr,k,com,pt)==(2,b"\1",4,COMM,0xa0)
    (ri,rid),(a,err),(z,idx),(t,rows)=items(pdu)
    assert (ri,a,err,z,idx,t)==(2,2,b"\0",2,b"\0",48)
    keys=[]
    for rt,body in items(rows):
        (ot,oid),(nt,null)=items(body)
        assert (rt,ot,nt,null)==(48,6,5,b"")
        keys.append(OE.index(tlv(ot,oid)))
    assert keys and len(keys)<=3
    return rid,keys
def value(idx,k): return bytes((idx,k,119))
def main():
    width=int(sys.argv[1]); mode=sys.argv[2]
    assert width in (1,64) and mode in ("ok","genErr","short")
    cpu=os.environ.get("BENCH_SERVER_CPU")
    if cpu: os.sched_setaffinity(0,{int(cpu)})
    ctl=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    ctl.bind((LOOP,0)); ctl.listen(4)
    sel=selectors.DefaultSelector();sel.register(ctl,selectors.EVENT_READ,None)
    ss=[]
    for i in range(width):
        s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,1<<20)
        s.bind((LOOP,0));ss.append(s);sel.register(s,selectors.EVENT_READ,i)
    wires=[[tlv(48,OE[k]+tlv(4,value(i,k))) for k in (0,1)] for i in range(width)]
    counts=[0,0,0];first=[]
    print(json.dumps({"control":ctl.getsockname()[1],"ports":[s.getsockname()[1] for s in ss],
                      "affinity":sorted(os.sched_getaffinity(0))}),flush=True)
    env=tlv(2,b"\1")+tlv(4,COMM); zero=tlv(2,b"\0")
    while True:
        for key,_ in sel.select():
            s,i=key.fileobj,key.data
            if i is None:
                conn,peer=s.accept()
                with conn:
                    assert peer[0]==LOOP
                    conn.sendall(json.dumps({"counts":counts,"first":first}).encode())
                continue
            data,peer=s.recvfrom(65535);counts[0]+=1
            assert peer[0]==LOOP
            try:
                rid,keys=parse(data)
                if len(first)<8: first.append([i,keys])
                err=tlv(2,b"\5")+tlv(2,b"\1") if mode=="genErr" and len(keys)>1 else zero+zero
                if mode=="short" and len(keys)>1: keys=keys[:-1]
                rows=tlv(48,b"".join(wires[i][k] for k in keys))
                response=tlv(48,env+tlv(0xa2,tlv(2,rid)+err+rows))
                assert s.sendto(response,peer)==len(response)
                counts[1]+=1
            except (ValueError,IndexError,AssertionError):
                counts[2]+=1
if __name__=="__main__": main()
