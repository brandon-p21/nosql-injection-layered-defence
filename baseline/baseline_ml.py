"""Reproduction of the existing feature-based ML detector (baseline B-ML).

Source study: H. Matholia and O. M. Adedayo, NoSQLiM811 MongoDB injection
dataset (Mendeley Data, 2026) and code at
https://github.com/research-dedseclab/MongoDB-Injection-Detection
(19 binary injection indicators + classical classifiers, tuned with
GridSearchCV on an F2 scorer).  This script:

  1. reproduces their pipeline on their own 1,600-query dataset
     (stratified 80/20 split, 5-fold grid search with a reduced grid);
  2. renders our portal's queries (benign log + 150 attack payloads)
     as MongoDB shell strings and tests the trained models on them
     (cross-dataset generalisation);
  3. saves the best model for inline use as baseline config "BML".
"""
import json
import pickle
import re
import sys
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import AdaBoostClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, fbeta_score, make_scorer, precision_score, recall_score
from sklearn.model_selection import GridSearchCV, StratifiedKFold, train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

sys.path.insert(0, "..")

WS = re.compile("[\u0009\u000A\u000B\u000C\u000D \u0085  ᠎ -     　]+")
RS = 42


def features(q):
    """The 19 indicators of the original FeatureExtractor (payload list not
    published in the repository, so containsPayload is always 0 there too)."""
    t = WS.sub("", q)
    has = lambda s, opts: int(any(o in s for o in opts))
    return [
        int("null" in q or "!= null" in q),
        has(q, ['""', "''", "' '", '" "']),
        has(t, ["/.*/", "/./", "/.", ".*", "^", "/@/", '""']),
        0,
        int("$regex" in q),
        has(q, ["dropDatabase", "drop", "remove"]),
        has(t, ["$exists", "$type"]),
        has(t, ["zzz", "~", "foo", "bar", "invalid", "dummy username", "dummy password",
                "ObjectId(9999999999999999999999999)", 'ObjectId("000000000000000000000000")',
                "ObjectId(0)", "ObjectId(1)", "ObjectId(000)", "123", "000"]),
        has(t, ["$eq", "$gt", "$gte", "$lt", "$lte", "$ne", "$in", "$nin", "$not"]),
        has(q, ["$or", "$and", "$not", "$nor"]),
        has(q, ["'1'=='1'", "1==1", "''==''", "'true'=='true'", "'hacked'=='hacked'", "|| true",
                "|| 1==1", "|| 'a'=='a", "> ''", ">= ''", '> ""', '>= ""', "> '0'", "== '0'"]),
        has(q, ["serverStatus", "killOp", "setProfilingLevel", "runCommand", "shutDownServer", "stats",
                "logout", "adminCommand", "hostInfo", "isMaster", "shutdown", "fsuncLock()"]),
        int("$where" in q),
        int("sleep(" in q),
        has(q, [";return", "return 1", "return true", "return(true)", "return 0"]),
        int("{}" in q or "[]" in q),
        int("//" in q),
        int(";db." in q or ";" in q),
        has(q, ["while(true)", "while(1)", "while(!0)"]),
    ]


def to_shell(op):
    """Render a querybuild operation as the MongoDB shell string the server would receive."""
    j = lambda o: json.dumps(o, default=str)
    if op["op"] == "find" and op["coll"] == "users":
        return f"db.users.findOne({j(op['filter'])})"
    if op["op"] == "find":
        return f"db.students.find({j(op['filter'])}, {j(op['projection'])})"
    if op["op"] == "update_many":
        return f"db.students.updateMany({j(op['filter'])}, {j(op['update'])})"
    return f"db.students.aggregate({j(op['pipeline'])})"


MODELS = {
    "DecisionTree": (DecisionTreeClassifier(random_state=RS),
                     {"criterion": ["entropy", "gini"], "max_depth": [3, 5, None], "min_samples_leaf": [1, 5]}),
    "RandomForest": (RandomForestClassifier(random_state=RS, n_jobs=2),
                     {"n_estimators": [200, 400], "max_depth": [None, 10], "max_features": ["sqrt", None]}),
    "AdaBoost": (AdaBoostClassifier(estimator=DecisionTreeClassifier(random_state=RS), random_state=RS),
                 {"n_estimators": [200, 400], "learning_rate": [0.1, 0.5, 1.0], "estimator__max_depth": [1, 2, 3]}),
    "MLP": (Pipeline([("s", StandardScaler()), ("m", MLPClassifier(random_state=RS, max_iter=3000))]),
            {"m__hidden_layer_sizes": [(64, 32), (128, 64, 32)], "m__alpha": [1e-4, 1e-3]}),
    "SVM": (Pipeline([("s", StandardScaler()), ("m", SVC(random_state=RS))]), {"m__gamma": [0.1, 0.5, 1.0, 2.0]}),
    "kNN": (KNeighborsClassifier(), {"n_neighbors": [3, 5, 7, 9], "weights": ["uniform", "distance"]}),
    "XGBoost": (XGBClassifier(eval_metric="logloss", random_state=RS, n_jobs=2),
                {"max_depth": [3, 5], "learning_rate": [0.05, 0.1], "n_estimators": [200, 400]}),
}
REPORTED_ACC = {"AdaBoost": 95.00, "MLP": 95.00, "RandomForest": 94.69, "SVM": 94.69,
                "DecisionTree": 94.38, "XGBoost": 94.06, "kNN": 93.75}


def scores(y, p):
    return {"accuracy": accuracy_score(y, p), "precision": precision_score(y, p, zero_division=0),
            "recall": recall_score(y, p, zero_division=0), "f1": f1_score(y, p, zero_division=0),
            "f2": fbeta_score(y, p, beta=2, zero_division=0),
            "fpr": float(((p == 1) & (y == 0)).sum() / max((y == 0).sum(), 1))}


def main():
    import querybuild as qb
    import payloads
    from workload import load_creds
    from train_detector import benign_log

    d = pd.read_csv("NoSQLiM811_dataset.csv")
    X = np.array([features(q) for q in d["query"]])
    y = d["label"].values
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=RS)

    creds = load_creds("../creds.csv")
    benign = [to_shell(q) for q in benign_log(creds, 2000, 2, set())]
    atk_q, atk_meta = [], []
    for p in payloads.build(creds):
        atk_q.append(to_shell(qb.build(p["endpoint"], p["body"], set(), creds[0]["student_id"])))
        atk_meta.append(p)
    Xo = np.array([features(q) for q in benign + atk_q])
    yo = np.r_[np.zeros(len(benign), int), np.ones(len(atk_q), int)]

    rows, fitted = [], {}
    f2 = make_scorer(fbeta_score, beta=2)
    for name, (est, grid) in MODELS.items():
        g = GridSearchCV(est, grid, scoring=f2, cv=StratifiedKFold(5, shuffle=True, random_state=RS), n_jobs=2)
        g.fit(Xtr, ytr)
        m = g.best_estimator_
        fitted[name] = m
        own = scores(yte, m.predict(Xte))
        t0 = time.perf_counter()
        po = m.predict(Xo)
        ms = (time.perf_counter() - t0) / len(Xo) * 1000
        cross = scores(yo, po)
        grp = {}
        for meta, hit in zip(atk_meta, po[len(benign):]):
            grp.setdefault(meta["group"], []).append(int(hit))
        rows.append({"model": name, "reported_acc_pct": REPORTED_ACC[name],
                     **{f"own_{k}": round(v, 4) for k, v in own.items()},
                     **{f"ours_{k}": round(v, 4) for k, v in cross.items()},
                     **{f"ours_recall_{k}": round(float(np.mean(v)), 3) for k, v in grp.items()},
                     "batch_ms_per_query": round(ms, 4), "best_params": json.dumps(g.best_params_)})
        print(name, "own acc %.4f" % own["accuracy"], "ours recall %.3f fpr %.4f" % (cross["recall"], cross["fpr"]), flush=True)
    out = pd.DataFrame(rows)
    out.to_csv("../results/baseline_ml_results.csv", index=False)
    best = out.sort_values(["own_f2", "own_accuracy"], ascending=False).iloc[0]["model"]
    with open("bml_model.pkl", "wb") as f:
        pickle.dump({"name": best, "model": fitted[best]}, f)
    print("selected for inline baseline:", best)
    pd.DataFrame({"query": benign + atk_q, "label": yo}).to_csv("../results/our_queries_as_shell_strings.csv", index=False)


if __name__ == "__main__":
    main()
