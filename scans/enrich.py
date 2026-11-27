import csv
import json
import sys
import urllib.request

in_file = sys.argv[1]
out_file = sys.argv[2]

# 1. Read the scan table
with open(in_file, newline="") as f:
    rows = list(csv.DictReader(f))
cves = sorted(set(r["cve"] for r in rows))
print("CVEs to look up:", len(cves))

# 2. Download the CISA KEV list (actively exploited vulnerabilities)
kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
with urllib.request.urlopen(kev_url, timeout=60) as resp:
    kev_data = json.load(resp)
kev = set(v["cveID"] for v in kev_data["vulnerabilities"])
print("CVEs in the KEV list:", len(kev))

# 3. Get EPSS scores from FIRST, 50 CVEs at a time
epss = {}
for i in range(0, len(cves), 50):
    batch = cves[i:i + 50]
    url = "https://api.first.org/data/v1/epss?cve=" + ",".join(batch)
    with urllib.request.urlopen(url, timeout=60) as resp:
        data = json.load(resp)
    for item in data["data"]:
        epss[item["cve"]] = (item["epss"], item["percentile"])
print("CVEs with an EPSS score:", len(epss))

# 4. Add the new columns to every row
for r in rows:
    score, pct = epss.get(r["cve"], ("", ""))
    r["epss"] = score
    r["epss_percentile"] = pct
    r["in_kev"] = "yes" if r["cve"] in kev else "no"

# 5. Save the new table
with open(out_file, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)

print("Saved", len(rows), "rows to", out_file)
print("Rows in KEV:", sum(r["in_kev"] == "yes" for r in rows))
