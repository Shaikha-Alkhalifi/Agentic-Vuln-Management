import csv
import pickle

from scipy.stats import kendalltau, rankdata

# 1. Load the final model and the scan table
with open("../training/model_gb.pkl", "rb") as f:
    model = pickle.load(f)
with open("../scans/round1_final.csv", newline="") as f:
    rows = list(csv.DictReader(f))

missing_epss = sum(1 for r in rows if r["epss"] == "")
X = [[float(r["cvss"] or 0), float(r["epss"] or 0), float(r["asset_criticality"])]
     for r in rows]

# 2. Score: likelihood (model) x impact (asset criticality)
likelihood = [max(0.0, float(s)) for s in model.predict(X)]
for r, x, s in zip(rows, X, likelihood):
    r["model_score"] = round(s, 4)
    r["priority"] = round(s * x[2], 4)

# 3. Rank both ways (1 = fix first)
prio = [r["priority"] for r in rows]
cvss = [x[0] for x in X]
rank_model = rankdata([-p for p in prio], method="min")
rank_cvss = rankdata([-c for c in cvss], method="min")
for r, a, b in zip(rows, rank_model, rank_cvss):
    r["rank_model"] = int(a)
    r["rank_cvss"] = int(b)
    r["rank_difference"] = int(b) - int(a)

tau, p = kendalltau(prio, cvss)
print("Vulnerabilities ranked:", len(rows), "- rows without EPSS (set to 0):", missing_epss)
print(f"Kendall's tau (our ranking vs CVSS-only): {tau:.3f}  (p-value {p:.4f})")
print("  (1 = same order, 0 = unrelated, -1 = opposite order)")


def show(title, items):
    print()
    print(title)
    print(f"  {'CVE':16}{'port':>6} {'service':10}{'CVSS':>6}{'EPSS':>8}{'crit':>5}"
          f"{'rank ours':>11}{'rank CVSS':>11}")
    for r in items:
        print(f"  {r['cve']:16}{r['port']:>6} {r['service'][:9]:10}{float(r['cvss'] or 0):6.1f}"
              f"{float(r['epss'] or 0):8.3f}{r['asset_criticality']:>5}"
              f"{r['rank_model']:>11}{r['rank_cvss']:>11}")


by_model = sorted(rows, key=lambda r: r["rank_model"])
by_cvss = sorted(rows, key=lambda r: r["rank_cvss"])
show("TOP 10 - our ranking:", by_model[:10])
show("TOP 10 - CVSS-only ranking:", by_cvss[:10])

for k in (10, 20):
    common = set(r["cve"] for r in by_model[:k]) & set(r["cve"] for r in by_cvss[:k])
    print(f"\nSame CVEs in both top {k}: {len(common)} of {k}")

show("BIGGEST DISAGREEMENTS - we rank much HIGHER than CVSS does:",
     sorted(rows, key=lambda r: -r["rank_difference"])[:5])
show("BIGGEST DISAGREEMENTS - we rank much LOWER than CVSS does:",
     sorted(rows, key=lambda r: r["rank_difference"])[:5])

kev_rows = [r for r in rows if r["in_kev"] == "yes"]
show("Vulnerabilities in KEV (really exploited):", kev_rows)

# 4. Save
fields = list(rows[0].keys())
with open("round1_ranked.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields)
    w.writeheader()
    w.writerows(by_model)
print("\nSaved round1_ranked.csv (sorted by our ranking)")
