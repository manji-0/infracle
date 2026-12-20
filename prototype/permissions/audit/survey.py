import json, os, re, subprocess, glob, collections
import os
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "../../.."))
B = os.environ.get("INFRACLE", os.path.join(REPO, "target/release/infracle"))
states=[p for p in glob.glob(REPO+"/prototype/**/*.json", recursive=True)+glob.glob(REPO+"/samples/**/*.json", recursive=True)+glob.glob(REPO+"/prototype/**/*.tfstate", recursive=True)
        if os.path.getsize(p)>2000 and "mock" not in os.path.basename(p)]
unknown=collections.Counter()
for p in sorted(states):
    try:
        txt=open(p).read()
        if '"aws_iam_role"' not in txt and '"google_service_account"' not in txt and '_iam_' not in txt: continue
    except Exception: continue
    g=subprocess.run([B,"import","terraform",p],capture_output=True,text=True)
    if g.returncode!=0: continue
    name=os.path.relpath(p,REPO).replace("/","_")
    out=f"repo-states/{name}.infra"; open(out,"w").write(g.stdout)
    sets=re.findall(r"^const (\w+): PermissionSet = \{(.*)\}$", g.stdout, re.M)
    if not sets: continue
    anyset=[n for n,b in sets if 'any("*")' in b]
    for m in re.finditer(r"the content of (\S+) is not in the state or in the table", g.stdout): unknown[m.group(1).split("/")[-1]]+=1
    c=subprocess.run([B,"compromise",out],capture_output=True,text=True)
    holds=re.findall(r"^permission set (\w+).*\n  holds: (.*)$", c.stdout, re.M)
    full=[n for n,h in holds if len(h.split(", "))>=max(2,len(sets)-1)]
    notes=len(re.findall(r"^// note:.*(not read|not in the state or|names nothing|map to no deed|not modeled)", g.stdout, re.M))
    print(f"{os.path.relpath(p,REPO):62} sets={len(sets):2} any*={len(anyset):2} hold-all={len(full):2} iam-notes={notes}")
print(unknown.most_common())
