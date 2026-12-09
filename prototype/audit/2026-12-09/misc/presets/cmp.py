import re,collections
R="/Users/manji0/src/infracle/"
# parse .infra
files={}
order=[]
for mod in ("aws","gcp","cloudflare"):
    s=open(R+f"presets/{mod}.infra").read()
    for m in re.finditer(r'export interface (\w+) extends (\w+) \{(.*?)\n\}',s,re.S):
        name,root,body=m.groups(); f=[]
        for l in body.strip().splitlines():
            mm=re.match(r'\s*(\w+)(: | = )(.*)$',l); f.append((mm.group(1),mm.group(2).strip(),mm.group(3)))
        d={k:(op,v) for k,op,v in f}
        mid=[f"{k}{' = ' if op=='=' else ': '}{v}" for k,op,v in f if k not in('label','source','asOf')]
        line=f"{mod}.{name}  extends {root}  {d['label'][1]}  "+"".join(x+"  " for x in mid)+f"source = {d['source'][1]}  asOf = {d['asOf'][1]}"
        order.append(line); files[f"{mod}.{name}"]=(root,d)
cli=open("all.txt").read().splitlines()
print("cli lines",len(cli),"file ifaces",len(order),"identical",cli==order)
for a,b in zip(cli,order):
    if a!=b: print("DIFF\n ",a,"\n ",b)
c=collections.Counter((k.split('.')[0]) for k in files); print(c)
print(collections.Counter(v[0] for v in files.values()))
# SOURCES table
src=open(R+"presets/SOURCES.md").read()
rows={}
for l in src.splitlines():
    if re.match(r'\| (aws|gcp|cloudflare)\.\w+ \|',l):
        c=[x.strip() for x in l.strip('|').split(' | ')]
        rows[c[0].strip()]=c
print("SOURCES rows",len(rows), "missing",set(files)-set(rows), set(rows)-set(files))
for k,(root,d) in files.items():
    c=rows[k]
    exp_of=root.lower()
    sla=d.get('sla',(None,'—'))[1]; typ=d.get('type',(None,'—'))[1].strip('"')
    lab=d['label'][1].strip('"'); so=d['source'][1].strip('"')
    try: same_sla = (sla=='—' and c[3]=='—') or float(sla)==float(c[3])
    except: same_sla=False
    if c[1]!=exp_of or not same_sla or c[4]!=typ or c[2]!=lab or c[5]!=so: print("ROWDIFF",k,c[1:6],exp_of,sla,typ,lab,so)
    # sla appears in quote
    if sla!='—':
        q=c[6]; 
        if not re.search(re.escape(str(float(sla)).rstrip('0').rstrip('.'))+r'(\.0+)?%',q) : print("SLA NOT IN QUOTE",k,sla,q[:80])
# constraint lists: SOURCES sec 4 and docs/presets.md
def names(text): return set(re.findall(r'`?((?:aws|gcp)\.)?([A-Z]\w+)`?',text))
doc=open(R+"docs/presets.md").read()
sec=doc.split("### Constraints in presets")[1].split("### How values are checked")[0]
for cons,key in (("in: Zone",('in','Zone')),("in: Region",('in','Region')),('mode: "failover"',('mode','"failover"'))):
    actual={k.split('.')[1] for k,(r,d) in files.items() if d.get(key[0],(0,0))[1]==key[1]}
    line=[l for l in sec.splitlines() if l.startswith(f"| `{cons}`")][0]
    listed=set(re.findall(r'`([A-Z]\w+)`',line))-{'Network'}
    print(cons,"docs: missing",actual-listed,"extra",listed-actual)
    s4=src.split("## 4. Constraints")[1].split("## 5.")[0]
    listed=set()
    for l in s4.splitlines():
        if l.startswith(f"| `{cons}`"): listed|=set(re.findall(r'(?:aws|gcp)\.(\w+)',l.split('|')[2]))
    print(cons,"SOURCES s4: missing",actual-listed,"extra",listed-actual)
noplace=[k for k,(r,d) in files.items() if r in('Component','Link') and 'in' not in d]
print("no placement:",noplace)
print("no type comp/link:",[k for k,(r,d) in files.items() if r in('Component','Link') and 'type' not in d])
print("asOf:",collections.Counter(d['asOf'][1] for r,d in files.values()))
print("scope set:",[k for k,(r,d) in files.items() if 'scope' in d])
