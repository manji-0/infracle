import re,subprocess,sys,os
B="/private/tmp/claude-501/s/197959600708/scratchpad/audit/infracle"
D="/private/tmp/claude-501/s/197959600708/scratchpad/audit/misc/presets/gen"
rows=[]
for l in open(os.path.dirname(D)+"/all.txt"):
    m=re.match(r'(\w+)\.(\w+)  extends (\w+)  "([^"]*)"  (.*)$',l.rstrip("\n"))
    mod,name,root,label,rest=m.groups()
    f={}
    for part in rest.split("  "):
        mm=re.match(r'(\w+)(: | = )(.*)$',part); f[mm.group(1)]=(mm.group(2).strip(),mm.group(3))
    rows.append((mod,name,root,f))
def run(*a):
    p=subprocess.run([B,*a],capture_output=True,text=True); return p.returncode,(p.stdout+p.stderr)
dom='const R: Region = { label: "r"%s }\nconst Z1: Zone = { label: "z1", in: R%s }\nconst Z2: Zone = { label: "z2", in: R%s }\n'
out=[]
for mod,name,root,f in rows:
  for est in (False,True):
    e=', estimate: 99.9' if est else ''
    imp=[name]; body=""
    sla=float(f['sla'][1]) if 'sla' in f else None
    if root=="Component":
        inn=f.get('in',(None,None))[1]
        place={'Zone':', in: Z1','Region':', in: R',None:', scope: "global"'}[inn]
        body=f'const C: {name} = {{ label: "c"{place}, fulfils: Ro{e} }}\nconst Ro: Role = {{ label: "ro", needs: 1 }}\nconst S: Service = {{ label: "s", slo: 99, window: 30d, requires: [Ro] }}\n'
    elif root=="Role":
        fo='mode' in f
        body=(f'const A: Component = {{ label: "a", type: "x", in: Z1, fulfils: {"primary(Ro)" if fo else "Ro"}{e} }}\nconst Bc: Component = {{ label: "b", type: "x", in: Z2, fulfils: Ro{e} }}\n'
              f'const Ro: {name} = {{ label: "ro", needs: 1{", switchover: 60s" if fo else ""} }}\nconst S: Service = {{ label: "s", slo: 99, window: 30d, requires: [Ro] }}\n')
    elif root=="Link":
        inn=f.get('in',(None,None))[1]
        place=', in: R' if inn else ''
        body=f'const N1: Network = {{ label: "n1", routes: {{ N2: L }} }}\nconst N2: Network = {{ label: "n2", routes: {{ N1: L }} }}\nconst L: {name} = {{ label: "l"{place}, between: [N1, N2]{e} }}\nconst X: Component = {{ label: "x", type: "vm", scope: "global", attaches: [N1], estimate: 100, sla: 100 }}\nconst Y: Component = {{ label: "y", type: "vm", scope: "global", attaches: [N2], estimate: 100, sla: 100 }}\nconst F: Flow = {{ label: "f", from: X, to: Y }}\n'
    else:
        inn=f.get('in',(None,None))[1]
        place={'Zone':', in: Z1','Region':', in: R',None:''}[inn]
        par=''
        if 'partOf' in f:
            p=f['partOf'][1]; imp.append(p)
            pin=[r for r in rows if r[1]==p and r[0]==mod][0][3].get('in',(None,None))[1]
            body+=f'const P: {p} = {{ label: "p"{", in: R" if pin else ""} }}\n'; par=', partOf: P'
        body+=f'const N: {name} = {{ label: "n"{place}{par} }}\nconst X: Component = {{ label: "x", type: "vm", scope: "global", attaches: [N], estimate: 100, sla: 100 }}\nconst Y: Component = {{ label: "y", type: "vm", scope: "global", attaches: [N], estimate: 100, sla: 100 }}\nconst F: Flow = {{ label: "f", from: X, to: Y }}\n'
    de=', estimate: 99.99' if est else ''
    src=f'module t\nimport {{ {", ".join(imp)} }} from "{mod}"\n'+dom%(de,de,de)+body
    fn=f'{D}/{mod}_{name}{"_est" if est else ""}.infra'
    open(fn,'w').write(src)
    rc,o=run('check',fn)
    diag=[x for x in o.splitlines() if x.strip() and not x.startswith('bounds') and x.strip()!='ok']
    rs,os_=run('avail',fn,'--basis','sla'); re_,oe=run('avail',fn,'--basis','estimate')
    def av(o):
        m=re.findall(r'^  availability \(exact\):\s+(.*)$',o,re.M) or re.findall(r'^  F  f  (.*)$',o,re.M); return m[0] if m else o.strip().splitlines()[-1][:80]
    out.append((mod,name,root,sla,est,rc,diag,rs,av(os_),re_,av(oe)))

bad=0
for mod,name,root,sla,est,rc,diag,rs,a_s,re_,a_e in out:
    exp_s = ('%.5f%%'%sla) if sla is not None else 'ND'
    ok_s = a_s==exp_s or (exp_s=='ND' and 'not decided' in a_s)
    # estimate expectation by hand: component 99.9 * its domains 99.99 each
    if not est: ok_e='not decided' in a_e; exp_e='ND'
    else: exp_e='?'; ok_e=None
    flag = '' if (rc==0 and not diag and ok_s and ok_e is not False) else 'XX'
    print(flag,mod,name,root,'est' if est else 'bare','check',rc,diag,'| sla',rs,a_s,'exp',exp_s,'| est',re_,a_e)

