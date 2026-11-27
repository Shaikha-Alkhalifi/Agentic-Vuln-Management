import csv
import sys

data_file = sys.argv[1]
assets_file = sys.argv[2]
out_file = sys.argv[3]

with open(assets_file, newline="") as f:
    crit = {r["port"]: r["asset_criticality"] for r in csv.DictReader(f)}

with open(data_file, newline="") as f:
    rows = list(csv.DictReader(f))

missing = set()
for r in rows:
    r["asset_criticality"] = crit.get(r["port"], "")
    if r["asset_criticality"] == "":
        missing.add(r["port"])

with open(out_file, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)

print("Saved", len(rows), "rows to", out_file)
if missing:
    print("WARNING - ports with no criticality:", sorted(missing, key=int))
