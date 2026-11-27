import csv
import sys
import xml.etree.ElementTree as ET

xml_file = sys.argv[1]
csv_file = sys.argv[2]

tree = ET.parse(xml_file)
rows = []
seen = set()

for port in tree.getroot().iter("port"):
    state = port.find("state")
    if state is None or state.get("state") != "open":
        continue

    svc = port.find("service")
    service = svc.get("name", "") if svc is not None else ""
    product = svc.get("product", "") if svc is not None else ""
    version = svc.get("version", "") if svc is not None else ""

    for script in port.findall("script"):
        if script.get("id") != "vulners":
            continue
        for entry in script.iter("table"):
            info = {e.get("key"): (e.text or "") for e in entry.findall("elem")}
            cve = info.get("id", "")
            if not cve.startswith("CVE-"):
                continue
            if (port.get("portid"), cve) in seen:
                continue
            seen.add((port.get("portid"), cve))
            rows.append({
                "port": port.get("portid"),
                "service": service,
                "product": product,
                "version": version,
                "cve": cve,
                "cvss": info.get("cvss", ""),
                "exploit_available": info.get("is_exploit", ""),
            })

with open(csv_file, "w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["port"])
    writer.writeheader()
    writer.writerows(rows)

print("Saved", len(rows), "rows to", csv_file)


