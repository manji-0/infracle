import subprocess, sys, time
B, f, tmo = sys.argv[1], sys.argv[2], int(sys.argv[3])
def t(cmd):
    s = time.time()
    try:
        r = subprocess.run([B, cmd, f], capture_output=True, text=True, timeout=tmo)
        return "%.2fs" % (time.time() - s), r.stdout
    except subprocess.TimeoutExpired:
        return ">%ds" % tmo, ""
v, out = t("verify")
verdict = [l.split(": ")[-1] for l in out.splitlines() if l.startswith("cannot(")]
c, _ = t("compromise")
print(f"{f:22} verify {v:8} ({verdict[0] if verdict else '?'})  compromise {c}")
