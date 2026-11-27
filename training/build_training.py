import csv
import json
import os
import time
import urllib.request

# Server programs similar to our lab, with simulated asset criticality
# (same rules as Section 4.5: 3 = high, 2 = medium, 1 = low)
PRODUCTS = [
    ("cpe:2.3:a:apache:http_server", "web", 3),
    ("cpe:2.3:a:apache:tomcat", "web", 3),
    ("cpe:2.3:a:apache:struts", "web", 3),
    ("cpe:2.3:a:f5:nginx", "web", 3),
    ("cpe:2.3:a:nginx:nginx", "web", 3),
    ("cpe:2.3:a:php:php", "web", 3),
    ("cpe:2.3:a:oracle:weblogic_server", "web", 3),
    ("cpe:2.3:a:atlassian:confluence_server", "web", 3),
    ("cpe:2.3:a:openbsd:openssh", "admin", 3),
    ("cpe:2.3:a:oracle:mysql", "database", 3),
    ("cpe:2.3:a:postgresql:postgresql", "database", 3),
    ("cpe:2.3:a:mariadb:mariadb", "database", 3),
    ("cpe:2.3:a:samba:samba", "file_sharing", 2),
    ("cpe:2.3:a:proftpd:proftpd", "file_sharing", 2),
    ("cpe:2.3:a:beasts:vsftpd", "file_sharing", 2),
    ("cpe:2.3:a:postfix:postfix", "email", 2),
    ("cpe:2.3:a:exim:exim", "email", 2),
    ("cpe:2.3:a:microsoft:exchange_server", "email", 2),
    ("cpe:2.3:a:isc:bind", "dns", 2),
    ("cpe:2.3:a:tightvnc:tightvnc", "remote_access", 2),
    ("cpe:2.3:a:unrealircd:unrealircd", "chat", 1),
    ("cpe:2.3:a:x.org:xorg-server", "display", 1),
    ("cpe:2.3:a:oracle:jdk", "other", 1),
]

API_KEY = os.environ.get("NVD_API_KEY", "")
WAIT = 0.7 if API_KEY else 6.5   # NVD rate limit


def get_json(url, headers=None, tries=5):
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers=headers or {})
            with urllib.request.urlopen(req, timeout=120) as resp:
                return json.load(resp)
        except Exception as e:
            print("   retrying after error:", e)
            time.sleep(30)
    raise RuntimeError("Failed: " + url)


def cvss_of(metrics):
    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"]:
        if metrics.get(key):
            return metrics[key][0]["cvssData"]["baseScore"]
    return None


# 1. Download CVEs for each product from NVD
cves = {}
headers = {"apiKey": API_KEY} if API_KEY else {}
for cpe, category, crit in PRODUCTS:
    start = 0
    while True:
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?virtualMatchString="
               + cpe + "&resultsPerPage=2000&startIndex=" + str(start))
        data = get_json(url, headers)
        for item in data["vulnerabilities"]:
            c = item["cve"]
            score = cvss_of(c.get("metrics", {}))
            if score is None or c["id"] in cves:
                continue
            cves[c["id"]] = {"cve": c["id"], "product": cpe.split(":")[4],
                             "category": category, "published": c["published"][:10],
                             "cvss": score, "asset_criticality": crit}
        start += data["resultsPerPage"]
        time.sleep(WAIT)
        if start >= data["totalResults"] or data["resultsPerPage"] == 0:
            break
    print(cpe.split(":")[4], "- total CVEs so far:", len(cves))

# 2. Download the CISA KEV list
kev_data = get_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
kev = set(v["cveID"] for v in kev_data["vulnerabilities"])

# 3. Get EPSS scores, 80 CVEs at a time
ids = sorted(cves)
for i in range(0, len(ids), 80):
    batch = ids[i:i + 80]
    data = get_json("https://api.first.org/data/v1/epss?limit=100&cve=" + ",".join(batch))
    for item in data["data"]:
        cves[item["cve"]]["epss"] = item["epss"]
        cves[item["cve"]]["epss_percentile"] = item["percentile"]
    if i % 2000 == 0:
        print("EPSS:", i, "of", len(ids))

# 4. Add KEV and the target (what the model learns to predict)
rows = []
for c in cves.values():
    if "epss" not in c:
        continue
    c["in_kev"] = 1 if c["cve"] in kev else 0
    c["target"] = round(c["in_kev"] * c["asset_criticality"] / 3, 3)
    rows.append(c)

# 5. Save
fields = ["cve", "product", "category", "published", "cvss", "epss",
          "epss_percentile", "asset_criticality", "in_kev", "target"]
with open("training_data.csv", "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    writer.writerows(rows)

print("Saved", len(rows), "CVEs to training_data.csv")
print("CVEs in KEV:", sum(r["in_kev"] for r in rows))
