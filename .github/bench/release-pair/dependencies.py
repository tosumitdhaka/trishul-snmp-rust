#!/usr/bin/env python3
"""Linux workflow dependency provenance; builds use detached, nonshipping harnesses only."""
import collections, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tomllib
from pathlib import Path

root=Path(os.environ['ROOT']).resolve()
kit=Path(os.environ['KIT']).resolve()
src={k:root/(k+'-src') for k in 'AB'}
rev={'A':'d2575091c4f7c177a517e21a93382eb16eb275a8','B':'f9951914d39587fa48edd74e23dd62051d93325b'}
version={'A':'0.2.4','B':'0.2.5'}
def run(argv,cwd,env=None):
    p=subprocess.run(argv,cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    if p.returncode: raise RuntimeError(f"{argv[0]} {argv[1]} exit {p.returncode}: {p.stderr[-2000:]}")
    return p.stdout
def sha(data): return hashlib.sha256(data).hexdigest()
def digest(x): return sha(json.dumps(x,sort_keys=True,separators=(',',':')).encode())
def dump(path,x): path.write_text(json.dumps(x,sort_keys=True,indent=2)+'\n')
def gitsha(cwd): return run(['git','rev-parse','HEAD'],cwd).strip()
host=re.search(r'^host: (\S+)$',run(['rustc','-vV'],root),re.M)[1]
def records(lock):
    raw=tomllib.loads(lock.read_text())['package']
    return sorted(([p['name'],p['version'],p.get('source','path'),p.get('checksum','')] for p in raw))
def diff(a,b): return sorted(map(list,set(map(tuple,a))-set(map(tuple,b))))
def graph(cwd,pkg,features,normalize_local=False):
    """Cargo tree expands the target's package/feature graph; keep normal-only and normal+build."""
    lock=cwd/'Cargo.lock'
    rs=records(lock)
    by={}
    for name,v,s,c in rs:
        if (name,v) in by: raise ValueError(f'ambiguous source: {name} {v}')
        by[name,v]=[s,c]
    trees={}
    for edges in ('normal','normal,build'):
        argv=['cargo','tree','--locked','--offline','--manifest-path',str(cwd/'Cargo.toml'),'-p',pkg,'--target',host,'--edges',edges,'--no-dedupe','--prefix','depth','--format','{p}|{f}']+features
        out=run(argv,cwd)
        # Depth+node stream with edge nesting; {p} may include a local path or "(proc-macro)".
        nodes=[]
        for line in out.splitlines():
            if not line.strip(): continue
            if line.strip() in ('[build-dependencies]','[dev-dependencies]'):
                nodes.append(['section',line.strip()]);continue
            m=re.match(r'^\s*(\d+)\s*([A-Za-z0-9_-]+) v([^\s|]+)([^|]*)\|(.*)$',line)
            if not m: raise ValueError('unsupported Cargo tree row: '+line[:160])
            depth,name,v,dec,fs=m.groups()
            s,c=by[name,v]
            f=tuple(sorted(x for x in fs.strip().split(',') if x))
            nodes.append([int(depth),name,'LOCAL' if normalize_local and s=='path' else v,s,c,list(f),'proc-macro' in dec])
        assert nodes and nodes[0][0]==0 and nodes[0][1]==pkg, (pkg,nodes[:1])
        trees[edges]={'digest':digest(nodes),'nodes':nodes}
    return trees
def write_inventory():
    d={'arm_sha':rev,'host':host,'toolchain':run(['rustc','-vV'],root).strip(),'native_mode':'cargo build -p trishul-snmp --all-features --release --locked','python_mode':'standalone extension manifest --release --locked (abi3-py310)','arms':{}}
    for k in 'AB':
        assert gitsha(src[k])==rev[k]
        d['arms'][k]={}
        for label,cwd,pkg,flags in [('native',src[k],'trishul-snmp',['--all-features']),('python',src[k]/'crates/trishul-snmp-py','trishul-snmp-py',[])]:
            lock=cwd/'Cargo.lock'; records_all=records(lock)
            rel=str(lock.relative_to(src[k]))
            refblob=run(['git','rev-parse','HEAD:'+rel],src[k]).strip()
            assert run(['git','hash-object',str(lock)],src[k]).strip()==refblob, f'{k}: {rel} modified'
            d['arms'][k][label]={'records':records_all,'lock_package_count':len(records_all),'lock_sha256':sha(lock.read_bytes()),'git_lock_blob':refblob,'active':graph(cwd,pkg,flags,True)}
    d['differences']={}
    for typ in ('native','python'):
        a=d['arms']['A'][typ]; b=d['arms']['B'][typ]
        ar=[x for x in a['records'] if x[2]!='path']; br=[x for x in b['records'] if x[2]!='path']
        d['differences'][typ]={'registry_lock_only_A':diff(ar,br),'registry_lock_only_B':diff(br,ar),'normal_feature_tree_equal':a['active']['normal']['digest']==b['active']['normal']['digest'],'normal_and_build_feature_tree_equal':a['active']['normal,build']['digest']==b['active']['normal,build']['digest']}
    dump(root/'dependencies.json',d); return d
def manifest(k):
    # Same external driver code, package profile, local library feature set and direct deps in both arms.
    lib=str(src[k]); profile=tomllib.loads((src[k]/'Cargo.toml').read_text())['profile']['release']
    assert profile=={'opt-level':3,'lto':'thin','codegen-units':1,'strip':'symbols','panic':'unwind'}
    return f"""[package]
name = "rb-common"
version = "0.0.0"
edition = "2024"
rust-version = "1.88"
[workspace]
resolver = "3"
[dependencies]
trishul-snmp = {{ path = {json.dumps(lib)}, features = ["v3","mib","cli","serde","tracing"] }}
serde_json = "1"
tokio = {{ version = "1", features = ["rt-multi-thread","time","net","macros","sync"] }}
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
strip = "symbols"
panic = "unwind"
"""
def matches(d):
    projects={}
    for k in 'AB':
        q=root/('sensitivity-'+k);q.mkdir(exist_ok=False);(q/'src').mkdir()
        (q/'Cargo.toml').write_text(manifest(k))
        shutil.copyfile(root/k/'native-time.rs',q/'src/main.rs')
        projects[k]=q
    assert (projects['A']/'src/main.rs').read_bytes()==(projects['B']/'src/main.rs').read_bytes(), 'native timing driver differs'
    # Preserve as-built lockfiles. Seed only the OPTIONAL external B resolver; --offline prunes its dev-only deps.
    b=projects['B']; shutil.copyfile(src['B']/'Cargo.lock',b/'Cargo.lock')
    run(['cargo','metadata','--offline','--format-version','1','--filter-platform',host],b)
    txt=(b/'Cargo.lock').read_text()
    pattern=r'(?m)^name = "trishul-snmp"\nversion = "0[.]2[.]5"$'
    txt,n=re.subn(pattern,'name = "trishul-snmp"\nversion = "0.2.4"',txt);assert n==1
    a=projects['A'];(a/'Cargo.lock').write_text(txt)
    recorded={}; hashes={}; states={}
    for k,q in projects.items():
        rs=records(q/'Cargo.lock')
        ext=[x for x in rs if x[2]!='path']
        # Reject any unknown or drifted registry dependency not supplied in candidate native root lock.
        if diff(ext,[x for x in d['arms']['B']['native']['records'] if x[2]!='path']):
            raise ValueError('external resolver selected a dependency not present in the B lock')
        gt=graph(q,'rb-common',[],True)
        recorded[k]={'registry':ext,'active':gt,'driver_sha256':sha((q/'src/main.rs').read_bytes()),'external_lock_sha256':sha((q/'Cargo.lock').read_bytes())}
        states[k]=(ext,gt)
    if states['A']!=states['B']: raise ValueError('complete external registry checksums / target-enabled graph incl build edges differs')
    # Compare the actual rustc invocation products as well, not just lock records.
    builds={}; outputs={}
    for k,q in projects.items():
        target=root/('sensitivity-target-'+k);build=root/('sensitivity-build-'+k)
        assert not target.exists() and not build.exists()
        env=dict(os.environ,CARGO_TARGET_DIR=str(target),CARGO_BUILD_BUILD_DIR=str(build),RB_KIT_ABS=str(kit),RB_VERSION=version[k],RB_COMPILED_SHA=rev[k])
        output=run(['cargo','build','--offline','--locked','--release','--bin','rb-common','--message-format','json'],q,env)
        msgs=[json.loads(line) for line in output.splitlines() if line.startswith('{')]
        artifacts=[x for x in msgs if x.get('reason')=='compiler-artifact']
        real=[x for x in artifacts if x['target']['name']=='rb-common' and 'bin' in x['target']['kind'] and x.get('executable')]
        assert len(real)==1 and real[0].get('fresh') is False,'missing fresh analysis driver artifact'
        assert Path(real[0]['target']['src_path']).resolve()==(q/'src/main.rs').resolve()
        libs=[x for x in artifacts if x['target']['name']=='trishul_snmp' and 'lib' in x['target']['kind']]
        assert len(libs)==1 and Path(libs[0]['target']['src_path']).resolve()==(src[k]/'src/lib.rs').resolve(),'wrong library compilation'
        binpath=Path(real[0]['executable']).resolve();assert binpath.is_relative_to(target.resolve())
        # Normalized package IDs for external *registry* artifacts only; path crates checked separately.
        graph_units=sorted(json.dumps([x['package_id'],sorted(x['target']['kind']),x['target']['name'],sorted(x['features']),x['profile']],sort_keys=True) for x in artifacts if not x['package_id'].startswith('path+'))
        builds[k]=digest(graph_units)
        outputs[k]=binpath
        recorded[k]['binary_sha256']=sha(binpath.read_bytes())
        recorded[k]['compiled_registry_units_digest']=builds[k]
        recorded[k]['library_features']=sorted(libs[0]['features'])
        recorded[k]['input_sha']=gitsha(src[k])
        # Ensure the compiled artifact responds; the same source and in-binary compile-time IDs are guarded above.
        identity=run([str(binpath),'--identity'],root)
        if json.loads(identity)!={'source':rev[k],'version':version[k],'counting':False}: raise ValueError('sensitivity identity differs from pinned arm')
        recorded[k]['identity']=identity.strip()
    if builds['A']!=builds['B'] or recorded['A']['library_features']!=recorded['B']['library_features']:raise ValueError('compiled registry unit features/profiles or library features differ')
    if recorded['A']['binary_sha256']==recorded['B']['binary_sha256']:raise ValueError('identical binaries did not prove independent arm identity')
    for k in 'AB': shutil.copy2(outputs[k],root/k/'sensitivity-time')
    return {'status':'available','label':'secondary common normal+build dependency graph, external driver; not as-released artifacts','inputs':recorded}
if __name__=='__main__':
    d=write_inventory() # strict primary provenance; never reinterpret missing primary graph as success
    try:
        sensitivity=matches(d)
    except (RuntimeError,ValueError,KeyError,AssertionError,OSError) as ex:
        # Optional cohort only. Retain the reason rather than mislabeling unlike graphs as matched.
        for k in 'AB':
            p=root/k/'sensitivity-time'
            if p.exists(): p.unlink()
        sensitivity={'status':'unavailable','reason':str(ex)[:2200],'error_type':type(ex).__name__}
    d['sensitivity']=sensitivity;dump(root/'dependencies.json',d)
    print('RELEASE_GRAPH '+json.dumps({'native':d['differences']['native'],'python':d['differences']['python'],'sensitivity':sensitivity['status'],'reason':sensitivity.get('reason'),'provenance_sha256':sha((root/'dependencies.json').read_bytes())},sort_keys=True))
