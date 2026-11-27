# Small update for agent.py: skip ping check in Nmap, clear message for empty scans,
# and wait longer when Gemini is busy.
s = open("agent.py").read()

old1 = '["nmap", "-sV", "--script", "vulners", TARGET, "-oX", xml]'
new1 = '["nmap", "-Pn", "-sV", "--script", "vulners", TARGET, "-oX", xml]'

old2 = '''    for cmd in steps:
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    with open(base + "_final.csv", newline="") as f:'''
new2 = '''    subprocess.run(steps[0], check=True, stdout=subprocess.DEVNULL)
    with open(base + "_meta.csv", newline="") as f:
        found = list(csv.DictReader(f))
    if not found:
        return {"round": round_name, "vulnerabilities": 0,
                "note": "The scan found no vulnerabilities. Either everything is fixed, "
                        "or the target was not reachable. Check the scan before closing tickets."}
    for cmd in steps[1:]:
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    with open(base + "_final.csv", newline="") as f:'''

old3 = '''    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            msg = e.read().decode()[:300]
            if e.code in (429, 500, 503):
                print(f"   (Gemini busy or rate limit, waiting 30 s: {e.code})")
                time.sleep(30)
                continue'''
new3 = '''    for attempt in range(8):
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            msg = e.read().decode()[:300]
            if e.code in (429, 500, 503):
                wait = min(30 * (attempt + 1), 120)
                print(f"   (Gemini busy or rate limit, waiting {wait} s: {e.code})")
                time.sleep(wait)
                continue'''
old4 = 'raise SystemExit("Gemini did not answer after 5 tries.")'
new4 = 'raise SystemExit("Gemini did not answer after 8 tries. Wait a few minutes and run again.")'

for old, new in [(old1, new1), (old2, new2), (old3, new3), (old4, new4)]:
    if old not in s:
        raise SystemExit("Could not find a part to update. Send a screenshot to Claude.")
    s = s.replace(old, new)
open("agent.py", "w").write(s)
print("agent.py updated")

