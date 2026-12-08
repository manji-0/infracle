"""Compare `infracle verify` of a hand-written ring model with its `replicas` rewrite (P22).

Drops what only the hand-written form has: lines that name its invented parts (cut sets,
importance, blast radius), those names in the event lists, and the cut set counts they
lengthen. Everything else, verdicts and figures included, must match.

usage: python3 same_ring.py HAND.txt REPLICAS.txt NAME...
  e.g. infracle verify loki-aws/intent.infra > hand.txt
       infracle verify loki-aws/probe-ring-replicas.infra > rep.txt
       python3 same_ring.py hand.txt rep.txt ReplicaA ReplicaC ReplicaD IngZoneA IngZoneC IngZoneD
"""
import difflib
import re
import sys

hand, rep, names = sys.argv[1], sys.argv[2], sys.argv[3:]
name = re.compile(r"\b(" + "|".join(names) + r")\b")


def norm(path):
    out = []
    for line in open(path):
        if "minimal cut sets (size" in line:
            line = re.sub(r"\d+$", "N", line.rstrip()) + "\n"
        elif re.match(r"\s*(basic events|outages):", line):
            line = re.sub(r"\d+: ", "", line)
            line = name.sub("", line)
            line = re.sub(r"(, )+", ", ", line)
            line = re.sub(r"(: |\()(, )", r"\1", line)
            line = re.sub(r", (\)|\n)", r"\1", line)
        elif name.search(line):
            continue
        out.append(line)
    return out


a, b = norm(hand), norm(rep)
diff = list(difflib.unified_diff(a, b, "hand", "replicas", n=0))
sys.stdout.writelines(diff)
print(f"{len(a)} vs {len(b)} lines; {'SAME' if not diff else 'DIFFERENT'}")
sys.exit(1 if diff else 0)
