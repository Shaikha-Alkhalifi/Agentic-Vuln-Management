import csv
import pickle
import statistics

from sklearn.ensemble import GradientBoostingRegressor
from sklearn.linear_model import LinearRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import RepeatedStratifiedKFold

# 1. Load the training data
with open("training_data.csv", newline="") as f:
    rows = list(csv.DictReader(f))
X = [[float(r["cvss"]), float(r["epss"]), float(r["asset_criticality"])] for r in rows]
y = [float(r["target"]) for r in rows]
kev = [int(r["in_kev"]) for r in rows]
print("Training CVEs:", len(rows), "- exploited (KEV):", sum(kev))


def top_k_hits(scores, labels, k=50):
    order = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)
    return sum(labels[i] for i in order[:k])


# 2. Test each method 25 times (5 folds x 5 repeats) on CVEs it has not seen
methods = ["Gradient boosting", "Linear regression", "CVSS only"]
results = {m: {"ap": [], "top50": []} for m in methods}
splitter = RepeatedStratifiedKFold(n_splits=5, n_repeats=5, random_state=42)

for train_idx, test_idx in splitter.split(X, kev):
    X_train = [X[i] for i in train_idx]
    y_train = [y[i] for i in train_idx]
    X_test = [X[i] for i in test_idx]
    kev_test = [kev[i] for i in test_idx]

    gb = GradientBoostingRegressor(n_estimators=200, max_depth=3,
                                   learning_rate=0.05, random_state=42)
    gb.fit(X_train, y_train)
    lr = LinearRegression().fit(X_train, y_train)

    scores = {
        "Gradient boosting": list(gb.predict(X_test)),
        "Linear regression": list(lr.predict(X_test)),
        "CVSS only": [x[0] for x in X_test],
    }
    for m in methods:
        results[m]["ap"].append(average_precision_score(kev_test, scores[m]))
        results[m]["top50"].append(top_k_hits(scores[m], kev_test))

# 3. Print the results (mean and standard deviation over the 25 runs)
print()
print("Method               Avg precision (+/-)    Exploited CVEs in top 50 (+/-)")
for m in methods:
    ap = results[m]["ap"]
    t = results[m]["top50"]
    print(f"{m:20} {statistics.mean(ap):.3f} ({statistics.stdev(ap):.3f})"
          f"          {statistics.mean(t):.1f} ({statistics.stdev(t):.1f})")

# 4. Train the final model on all data and save it
final = GradientBoostingRegressor(n_estimators=200, max_depth=3,
                                  learning_rate=0.05, random_state=42)
final.fit(X, y)
with open("model.pkl", "wb") as f:
    pickle.dump(final, f)
print()
print("Feature importance (CVSS, EPSS, asset criticality):",
      [round(float(v), 3) for v in final.feature_importances_])
print("Saved the final model to model.pkl")

with open("evaluation_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["method", "run", "average_precision", "kev_in_top50"])
    for m in methods:
        for i, (a, t) in enumerate(zip(results[m]["ap"], results[m]["top50"])):
            w.writerow([m, i + 1, round(a, 4), t])
print("Saved all 25 runs to evaluation_results.csv")
