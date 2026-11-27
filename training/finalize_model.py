import csv
import pickle
import statistics

from scipy.stats import wilcoxon
from sklearn.ensemble import GradientBoostingRegressor
from sklearn.linear_model import LinearRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import RepeatedStratifiedKFold

# 1. Load training data and REMOVE every CVE that appears in our scan
with open("../scans/round1_final.csv", newline="") as f:
    scan_cves = set(r["cve"] for r in csv.DictReader(f))
with open("training_data.csv", newline="") as f:
    all_rows = list(csv.DictReader(f))
rows = [r for r in all_rows if r["cve"] not in scan_cves]
print("Training CVEs before:", len(all_rows))
print("Removed (also in our scan):", len(all_rows) - len(rows))
print("Training CVEs after:", len(rows), "- exploited (KEV):",
      sum(int(r["in_kev"]) for r in rows))

X = [[float(r["cvss"]), float(r["epss"]), float(r["asset_criticality"])] for r in rows]
y = [float(r["target"]) for r in rows]
kev = [int(r["in_kev"]) for r in rows]


def top_k_hits(scores, labels, k=50):
    order = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)
    return sum(labels[i] for i in order[:k])


# 2. The methods to compare
def make_models():
    return {
        "GB original (200 trees, depth 3)": GradientBoostingRegressor(
            n_estimators=200, max_depth=3, learning_rate=0.05, random_state=42),
        "GB simpler (100 trees, depth 2)": GradientBoostingRegressor(
            n_estimators=100, max_depth=2, learning_rate=0.05,
            min_samples_leaf=20, random_state=42),
        "GB simplest (depth 2, big leaves)": GradientBoostingRegressor(
            n_estimators=300, max_depth=2, learning_rate=0.03,
            min_samples_leaf=50, subsample=0.8, random_state=42),
        "Linear regression": LinearRegression(),
    }


names = list(make_models().keys()) + ["EPSS only", "CVSS only"]
results = {m: {"ap": [], "top50": []} for m in names}

# 3. Same 25 tests for every method
splitter = RepeatedStratifiedKFold(n_splits=5, n_repeats=5, random_state=42)
for train_idx, test_idx in splitter.split(X, kev):
    X_train = [X[i] for i in train_idx]
    y_train = [y[i] for i in train_idx]
    X_test = [X[i] for i in test_idx]
    kev_test = [kev[i] for i in test_idx]
    scores = {}
    for name, model in make_models().items():
        model.fit(X_train, y_train)
        scores[name] = list(model.predict(X_test))
    scores["EPSS only"] = [x[1] for x in X_test]
    scores["CVSS only"] = [x[0] for x in X_test]
    for m in names:
        results[m]["ap"].append(average_precision_score(kev_test, scores[m]))
        results[m]["top50"].append(top_k_hits(scores[m], kev_test))

# 4. Print results
print()
print(f"{'Method':36}{'Avg precision (SD)':22}{'KEV in top 50 (SD)':20}")
for m in names:
    ap, t = results[m]["ap"], results[m]["top50"]
    print(f"{m:36}{statistics.mean(ap):.3f} ({statistics.stdev(ap):.3f})"
          f"{'':7}{statistics.mean(t):.1f} ({statistics.stdev(t):.1f})")

# 5. Compare each gradient boosting setting with linear regression, test by test
print()
print("Gradient boosting vs linear regression (average precision, 25 paired tests):")
lr_ap = results["Linear regression"]["ap"]
for m in names[:3]:
    gb_ap = results[m]["ap"]
    wins = sum(g > l for g, l in zip(gb_ap, lr_ap))
    p = wilcoxon(gb_ap, lr_ap).pvalue
    print(f"  {m:36} GB better in {wins}/25 tests, p-value = {p:.4f}")
print("  (p-value below 0.05 = the difference is unlikely to be chance)")

# 6. Save all runs and the final models (trained on the clean data)
with open("finalize_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["method", "run", "average_precision", "kev_in_top50"])
    for m in names:
        for i, (a, t) in enumerate(zip(results[m]["ap"], results[m]["top50"])):
            w.writerow([m, i + 1, round(a, 4), t])

best_gb = max(names[:3], key=lambda m: statistics.mean(results[m]["ap"]))
print()
print("Best gradient boosting setting:", best_gb)
final = make_models()
for key, filename in [(best_gb, "model_gb.pkl"),
                      ("Linear regression", "model_lr.pkl")]:
    final[key].fit(X, y)
    with open(filename, "wb") as f:
        pickle.dump(final[key], f)
print("GB feature importance (CVSS, EPSS, asset criticality):",
      [round(float(v), 3) for v in final[best_gb].feature_importances_])
print("LR weights (CVSS, EPSS, asset criticality):",
      [round(float(v), 4) for v in final["Linear regression"].coef_])
print("Saved finalize_results.csv, model_gb.pkl and model_lr.pkl")

