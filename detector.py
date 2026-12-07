"""L4: query-log anomaly detection with Isolation Forest.

Every MongoDB operation the portal is about to run is turned into a numeric
feature vector describing its *shape* (operators, nesting, types, JS tokens).  The model is
trained only on benign traffic logs and flags requests that look unusual.
"""
import json
import re

import numpy as np

OPS = ["find:users", "find:students", "update_many:students", "aggregate:students"]
CMP = {"$ne", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$exists", "$type", "$not",
       "$nor", "$or", "$and", "$eq", "$elemMatch", "$size", "$all"}
JS_OPS = {"$where", "$function", "$accumulator"}
STAGE_RISK = {"$out", "$merge", "$lookup", "$unionWith", "$graphLookup"}
STR_FIELDS = {"username", "password", "name", "student_id", "email", "phone", "address", "programme"}
SPECIAL = re.compile(r"[$\{\}\(\);|\*\^\[\]<>=!&?+]")
JS_WORDS = re.compile(r"(function|return|sleep|while|this\.|=>|match\(|\|\||&&|typeof|constructor)", re.I)


def _walk(o, depth, acc, parent=None):
    acc["depth"] = max(acc["depth"], depth)
    if isinstance(o, dict):
        for k, v in o.items():
            k = str(k)
            acc["keys"] += 1
            if k.startswith("$"):
                acc["dollar"] += 1
                acc["cmp"] += k in CMP
                acc["js"] += k in JS_OPS
                acc["stage"] += k in STAGE_RISK
                acc["regex"] += k == "$regex"
                acc["upd"] += k in {"$inc", "$unset", "$rename", "$push", "$pull", "$mul", "$min", "$max"}
            elif k in STR_FIELDS and not isinstance(v, str):
                acc["typemix"] += 1
            _walk(v, depth + 1, acc, k)
    elif isinstance(o, list):
        acc["lists"] += 1
        for v in o:
            _walk(v, depth + 1, acc, parent)
    elif isinstance(o, str):
        acc["strs"].append(o)
    else:
        acc["nonstr"] += 1


FEATURE_NAMES = (["op_" + o for o in OPS] +
                 ["n_keys", "n_dollar", "n_cmp_ops", "n_js_ops", "n_risky_stages", "n_regex",
                  "n_update_ops", "n_type_mismatch", "max_depth", "n_lists", "n_nonstr",
                  "max_str_len", "n_special", "n_js_tokens", "pipeline_len", "proj_fields"])


def features(q):
    """q is the operation dict produced by querybuild.build()."""
    acc = {k: 0 for k in ("keys", "dollar", "cmp", "js", "stage", "regex", "upd", "typemix",
                          "depth", "lists", "nonstr")}
    acc["strs"] = []
    body = {k: q.get(k) for k in ("filter", "update", "pipeline") if q.get(k) is not None}
    _walk(body, 0, acc)
    s = " ".join(acc["strs"])
    proj = q.get("projection")
    return [1.0 if f"{q['op']}:{q['coll']}" == o else 0.0 for o in OPS] + [
        acc["keys"], acc["dollar"], acc["cmp"], acc["js"], acc["stage"], acc["regex"],
        acc["upd"], acc["typemix"], acc["depth"], acc["lists"], acc["nonstr"],
        max([len(x) for x in acc["strs"]] or [0]), len(SPECIAL.findall(s)),
        len(JS_WORDS.findall(s)), len(q.get("pipeline") or []),
        len(proj) if isinstance(proj, dict) else 0,
    ]


class FastForest:
    """Pure-numpy scorer for a fitted sklearn IsolationForest (same scores,
    avoids sklearn's per-call overhead on the request path)."""

    def __init__(self, model):
        from sklearn.ensemble._iforest import _average_path_length
        self.trees = []
        for est, feats in zip(model.estimators_, model.estimators_features_):
            t = est.tree_
            self.trees.append((t.children_left, t.children_right, feats[t.feature],
                               t.threshold, _average_path_length(t.n_node_samples)))
        self.c = _average_path_length([model._max_samples])[0]
        self.offset = model.offset_

    def score(self, x):  # sklearn decision_function equivalent (neg = anomaly)
        depth_sum = 0.0
        for left, right, feat, thr, apl in self.trees:
            n, d = 0, 0
            while left[n] != -1:
                n = left[n] if x[feat[n]] <= thr[n] else right[n]
                d += 1
            depth_sum += d + apl[n]
        return -(2 ** (-(depth_sum / len(self.trees)) / self.c)) - self.offset
