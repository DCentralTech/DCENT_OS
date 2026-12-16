import re
t = open("scratch/march-march8-transcript.log","rb").read().decode("utf-8","replace")
t = re.sub(r"\x1b\[[0-9;]*[mK]","",t)
for tag in ["---receipt---","---daemon---","---s82-latch---"]:
    i = t.rfind(tag)
    if i < 0:
        print("MISSING", tag); continue
    j = t.find("K1R-", i+12)
    seg = t[i:j]
    print("="*12, tag)
    seen = 0
    for l in seg.splitlines():
        if l.strip() and not l.startswith("# ") and "echo " not in l[:60]:
            print(l[:165])
            seen += 1
            if seen > 26: break
