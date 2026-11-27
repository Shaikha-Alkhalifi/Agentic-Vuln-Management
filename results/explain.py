import csv
import itertools
import math
import pickle
import random

# Exact SHAP values for our 3 inputs (CVSS, EPSS, asset criticality).
# With only 3 inputs we can compute them exactly: no extra library needed.

FEATURES = ["CVSS", "EPSS", "asset criticality"]

with open("../training/model_gb.pkl", "rb") as f:
    model = pickle.load(f)

# Background data: 200 random training CVEs (the "average" case)
with open("../training/training_data.csv", newline="") as f:
    train = list(csv.DictReader(f))
random.seed(42)
background = [[float(r["cvss"]), float(r["epss"]), float(r["asset_criticality"])]
              for r in random.sample(train, 200)]

with open("round1_ranked.csv", newline="") as f:
    rows = list(csv.DictReader(f))


def value(x, subset):
    """Average model output when only the inputs in 'subset' are known."""
    mixed = [[x[i] if i in subset else b[i] for i in range(3)] for b in background]
    return sum(model.predict(mixed)) / len(mixed)


def shap_values(x):
    n = 3
    cache = {}
    for size in range(n + 1):
        for s in itertools.combinations(range(n), size):
            cache[s] = value(x, s)
    phi = []
    for i in range(n):
        total = 0.0
        others = [j for j in range(n) if j != i]
        for size in range(n):
            for s in itertools.combinations(others, size):
                weight = math.factorial(size) * math.factorial(n - size - 1) / math.factorial(n)
                with_i = tuple(sorted(s + (i,)))
                total += weight * (cache[with_i] - cache[s])
        phi.append(total)
    return cache[()], phi


base = None
totals = [0.0, 0.0, 0.0]
for r in rows:
    x = [float(r["cvss"] or 0), float(r["epss"] or 0), float(r["asset_criticality"])]
    base, phi = shap_values(x)
    for i in range(3):
        r["shap_" + FEATURES[i].split()[0].lower()] = round(phi[i], 4)
        totals[i] += abs(phi[i])
    main = max(range(3), key=lambda i: abs(phi[i]))
    r["explanation"] = (f"Likelihood {float(r['model_score']):.2f} mainly because of "
                        f"{FEATURES[main]} = {x[main]:g} ({phi[main]:+.2f}); "
                        f"priority = likelihood x criticality {int(x[2])}")

print(f"Average model output (base value): {base:.3f}")
print()
print("Overall importance on our scan (mean |SHAP|):")
for i in range(3):
    print(f"  {FEATURES[i]:20} {totals[i] / len(rows):.4f}")

print()
print("Why the TOP 10 were ranked high (SHAP contribution to the likelihood):")
print(f"  {'rank':>4}  {'CVE':16}{'CVSS':>8}{'EPSS':>8}{'crit':>8}   explanation")
for r in sorted(rows, key=lambda r: int(r["rank_model"]))[:10]:
    print(f"  {r['rank_model']:>4}  {r['cve']:16}{float(r['shap_cvss']):+8.3f}"
          f"{float(r['shap_epss']):+8.3f}{float(r['shap_asset']):+8.3f}   {r['explanation']}")

with open("round1_explained.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
print()
print("Saved round1_explained.csv (every vulnerability with its SHAP values and explanation)")

# Optional chart (only if matplotlib is installed)
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    top = sorted(rows, key=lambda r: int(r["rank_model"]))[:10][::-1]
    labels = [r["cve"] for r in top]
    fig, ax = plt.subplots(figsize=(8, 5))
    left = [0.0] * len(top)
    for key, name, color in [("shap_cvss", "CVSS", "#4C78A8"),
                             ("shap_epss", "EPSS", "#F58518"),
                             ("shap_asset", "Asset criticality", "#54A24B")]:
        vals = [float(r[key]) for r in top]
        ax.barh(labels, vals, left=[l if v >= 0 else 0 for l, v in zip(left, vals)],
                color=color, label=name)
        left = [l + max(v, 0) for l, v in zip(left, vals)]
    ax.set_xlabel("Contribution to predicted likelihood (SHAP)")
    ax.set_title("Why our top 10 vulnerabilities were ranked high")
    ax.legend()
    fig.tight_layout()
    fig.savefig("shap_top10.png", dpi=150)
    print("Saved chart shap_top10.png")
except ImportError:
    print("(matplotlib not installed - chart skipped)")
