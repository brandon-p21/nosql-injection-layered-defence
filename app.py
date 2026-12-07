"""University student portal (Flask + MongoDB) with switchable defence layers.

DEFENCES env var, comma-separated subset of: L1,L2,L3,L4
  L1  input validation (reject $-operators / dotted keys, strict types, field whitelists, regex escaping)
  L2  schema validation + server hardening (collection $jsonSchema validators applied by the
      orchestrator, mongod started with --noscripting, $where replaced by native operators)
  L3  least-privilege RBAC (per-function DB accounts + app-level ownership/role checks)
  L4  Isolation-Forest anomaly detector on the query document (blocks flagged queries)
Baselines from existing practice/literature, for comparison:
  SAN  operator sanitiser in the style of mongo-sanitize / express-mongo-sanitize
       (silently strips keys that start with "$" or contain ".")
  BML  supervised feature-based ML detector reproduced from Matholia & Adedayo (2026)
       (19 binary indicators on the query string, model trained on NoSQLiM811)
With no layers the app reproduces insecure patterns common in tutorials and code reviews.
"""
import os
import pickle
import time

from flask import Flask, jsonify, request, g
from itsdangerous import URLSafeSerializer, BadSignature
from pymongo.errors import PyMongoError

from common import root_client, account_client, DB_NAME
import detector
import querybuild as qb

LAYERS = {x.strip() for x in os.environ.get("DEFENCES", "").split(",") if x.strip()}
app = Flask(__name__)


class _Json(app.json_provider_class):
    default = staticmethod(lambda o: str(o))   # ObjectId, datetime -> str


app.json = _Json(app)
signer = URLSafeSerializer("portal-demo-secret")
MAX_MS = 5000

# L3: reads go through a PII-free read-only view (like an SQL view WITH READ ONLY)
READ_COLL = "students_public" if "L3" in LAYERS else "students"

if "L3" in LAYERS:   # one narrowly-scoped account per function
    DB = {"users": account_client("auth")[DB_NAME],
          "find": account_client("reader")[DB_NAME],
          "aggregate": account_client("reader")[DB_NAME],
          "update_many": account_client("writer")[DB_NAME]}
else:                # insecure default: one all-powerful root connection
    _root = root_client()[DB_NAME]
    DB = {"users": _root, "find": _root, "aggregate": _root, "update_many": _root}

FOREST = None
if "L4" in LAYERS:
    with open(os.environ.get("MODEL_PATH", "iforest.pkl"), "rb") as f:
        FOREST = detector.FastForest(pickle.load(f))

BML = None
if "BML" in LAYERS:
    from baseline.baseline_ml import features as bml_features, to_shell
    with open(os.environ.get("BML_PATH", "baseline/bml_model.pkl"), "rb") as f:
        BML = pickle.load(f)["model"]


def sanitize(o):
    """mongo-sanitize style: drop any key that starts with '$' or contains '.'."""
    if isinstance(o, dict):
        return {k: sanitize(v) for k, v in o.items() if not (str(k).startswith("$") or "." in str(k))}
    if isinstance(o, list):
        return [sanitize(v) for v in o]
    return o


def reject(msg, code=400):
    return jsonify({"error": msg}), code


def session():
    try:
        return signer.loads(request.headers.get("X-Token", ""))
    except BadSignature:
        return None


@app.before_request
def start():
    g.t0 = time.perf_counter()


def handle(endpoint, need_login=True, staff_only=False):
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return reject("JSON object body required")
    s = session()
    if need_login and not s:
        return reject("login required", 401)
    if "SAN" in LAYERS:
        body = sanitize(body)
    try:
        q = qb.build(endpoint, body, LAYERS, s.get("sid") if s else None)
    except qb.Invalid as e:
        return reject(f"L1: {e}" if "L1" in LAYERS else str(e))
    if "L3" in LAYERS and s:
        if staff_only and s.get("role") not in ("staff", "admin"):
            return reject("L3: staff only", 403)
        if q["op"] == "update_many" and s.get("role") == "student" and q["filter"]["student_id"] != s.get("sid"):
            return reject("L3: may only update own profile", 403)
    if FOREST is not None and FOREST.score(detector.features(q)) < 0:
        return reject("L4: anomalous query", 403)
    if BML is not None and BML.predict([bml_features(to_shell(q))])[0] == 1:
        return reject("BML: classified as injection", 403)
    try:
        if q["coll"] == "users":
            return DB["users"].users.find_one(q["filter"], max_time_ms=MAX_MS)
        db = DB[q["op"]]
        if q["op"] == "find":
            res = list(db[READ_COLL].find(q["filter"], q["projection"]).limit(20).max_time_ms(MAX_MS))
            for r in res:
                r.pop("_id", None)
            return jsonify({"count": len(res), "results": res})
        if q["op"] == "update_many":
            r = db.students.update_many(q["filter"], q["update"])
            return jsonify({"matched": r.matched_count, "modified": r.modified_count})
        out = list(db[READ_COLL].aggregate(q["pipeline"], maxTimeMS=MAX_MS))
        return jsonify({"rows": out[:50]})
    except PyMongoError as e:
        return reject(f"db error: {type(e).__name__}", 500)


@app.post("/login")
def login():
    user = handle("/login", need_login=False)
    if isinstance(user, tuple) or hasattr(user, "status_code"):
        return user
    if not user:
        return reject("invalid credentials", 401)
    tok = signer.dumps({"u": user["username"], "role": user["role"], "sid": user.get("student_id")})
    return jsonify({"token": tok, "user": user["username"], "role": user["role"]})


@app.post("/search")
def search():
    return handle("/search")


@app.post("/profile/update")
def update_profile():
    return handle("/profile/update")


@app.post("/report")
def report():
    return handle("/report", staff_only=True)


@app.after_request
def timing(resp):
    resp.headers["X-Server-Ms"] = f"{(time.perf_counter() - g.get('t0', time.perf_counter())) * 1000:.2f}"
    return resp
