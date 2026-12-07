"""Train and evaluate the L4 Isolation Forest.

Isolation Forest is unsupervised: it is fit on an *unlabelled* query log.  We
simulate a realistic log = 6,000 benign queries + the attack queries from a
50 % stratified split of the payload set (~1.2 % of the log).  Evaluation uses
2,000 unseen benign queries and the held-out 50 % of attacks, so no attack
query used for fitting is used for scoring.

usage: python train_detector.py base   (queries as built with no other layers -> L4-only config)
       python train_detector.py c4     (queries as built with L1-L3 active  -> C4 config)
"""
import json
import pickle
import random
import sys
import time

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix

import detector
import payloads
import querybuild as qb
from workload import Benign, load_creds

N_EST, MAX_SAMPLES, CONT = 300, 1024, 0.01


def benign_log(creds, n, seed, layers):
    b = Benign(creds, seed)
    out = []
    while len(out) < n:
        me = b.r.choice(creds)
        ep, body = b.any(me)
        out.append(qb.build(ep, body, layers, me["student_id"]))
    return out


def attack_queries(creds, layers):
    qs, kept = [], []
    for p in payloads.build(creds):
        try:
            qs.append(qb.build(p["endpoint"], p["body"], layers, creds[0]["student_id"]))
            kept.append(p)
        except qb.Invalid:
            pass
    return qs, kept


def split(kept, seed=0):
    rng, tr, te = random.Random(seed), [], []
    for g in sorted({p["group"] for p in kept}):
        gi = [i for i, p in enumerate(kept) if p["group"] == g]
        rng.shuffle(gi)
        h = len(gi) // 2
        tr += gi[:h]
        te += gi[h:]
    return tr, te


def evaluate(model, Xb, Xa_te, kept_te):
    X = np.vstack([Xb, Xa_te])
    y = np.r_[np.zeros(len(Xb)), np.ones(len(Xa_te))]
    pred = (model.predict(X) == -1).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    groups = {}
    for p, hit in zip(kept_te, pred[len(Xb):]):
        groups.setdefault(p["group"], []).append(int(hit))
    return {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
            "precision": float(precision_score(y, pred, zero_division=0)),
            "recall": float(recall_score(y, pred, zero_division=0)),
            "f1": float(f1_score(y, pred, zero_division=0)), "fpr": float(fp / (fp + tn)),
            "recall_by_group": {k: float(np.mean(v)) for k, v in groups.items()}}


def main(mode):
    layers = set() if mode == "base" else {"L1", "L2", "L3"}
    creds = load_creds()
    Xben = np.array([detector.features(q) for q in benign_log(creds, 6000, 1, layers)])
    Xb = np.array([detector.features(q) for q in benign_log(creds, 2000, 2, layers)])
    aq, kept = attack_queries(creds, layers)
    Xa = np.array([detector.features(q) for q in aq])
    tr, te = split(kept)
    Xtr = np.vstack([Xben, Xa[tr]])
    model = IsolationForest(n_estimators=N_EST, max_samples=MAX_SAMPLES,
                            contamination=CONT, random_state=7).fit(Xtr)
    m = {"mode": mode, "attack_queries_reaching_detector": len(kept), "fit_log_size": len(Xtr),
         "fit_log_attack_share": len(tr) / len(Xtr), "test_benign": len(Xb), "test_attacks": len(te),
         "train_attack_ids": [kept[i]["id"] for i in tr]}
    m.update(evaluate(model, Xb, Xa[te], [kept[i] for i in te]))
    if mode == "base":   # sensitivity analysis for the report
        sens = []
        for label, fitX in (("benign-only log", Xben), ("log incl. attacks", Xtr)):
            for ms in (256, 1024):
                for c in (0.01, 0.02):
                    mm = IsolationForest(n_estimators=N_EST, max_samples=ms, contamination=c,
                                         random_state=7).fit(fitX)
                    r = evaluate(mm, Xb, Xa[te], [kept[i] for i in te])
                    sens.append({"fit_on": label, "max_samples": ms, "contamination": c,
                                 **{k: r[k] for k in ("precision", "recall", "f1", "fpr")}})
        m["sensitivity"] = sens
    ff = detector.FastForest(model)
    t0 = time.perf_counter()
    for x in Xb[:1000]:
        ff.score(x)
    m["score_ms_per_query"] = (time.perf_counter() - t0)   # 1000 queries -> seconds == ms/query
    m["fastforest_matches_sklearn"] = bool(np.all((np.array([ff.score(x) for x in Xb[:300]]) < 0)
                                                  == (model.predict(Xb[:300]) == -1)))
    print(json.dumps({k: v for k, v in m.items() if k not in ("sensitivity", "train_attack_ids")}, indent=2))
    with open(f"iforest_{mode}.pkl", "wb") as f:
        pickle.dump(model, f)
    with open(f"results/detector_metrics_{mode}.json", "w") as f:
        json.dump(m, f, indent=2)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "base")
