"""Pure functions that turn a request body into the MongoDB operation the portal
will run.  Used by the Flask app and by detector training, so the detector sees
exactly the query documents that would hit the database (the "query log")."""
import re

from common import PROGRAMMES, PUBLIC_FIELDS, UPDATABLE_FIELDS, EMAIL_RE, PHONE_RE


class Invalid(Exception):
    pass


# ---------------------------------------------------------------- L1 helpers
def no_operators(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if str(k).startswith("$") or "." in str(k):
                raise Invalid(f"illegal key {k!r}")
            no_operators(v)
    elif isinstance(o, list):
        for v in o:
            no_operators(v)
    elif isinstance(o, str) and o.startswith("$"):
        raise Invalid("illegal value")


def need_str(v, name, pattern=None, maxlen=64, optional=False):
    if v is None and optional:
        return None
    if not isinstance(v, str) or not (0 < len(v) <= maxlen):
        raise Invalid(f"{name} must be a string")
    if pattern and not re.match(pattern, v):
        raise Invalid(f"{name} has an invalid format")
    return v


def only_keys(body, allowed):
    extra = set(body) - set(allowed)
    if extra:
        raise Invalid(f"unexpected fields {sorted(extra)}")


# ---------------------------------------------------------------- builders
def login(b, L):
    u, p = b.get("username"), b.get("password")
    if "L1" in L:
        only_keys(b, ["username", "password"])
        need_str(u, "username", r"^[a-z0-9_]{3,32}$", 32)
        need_str(p, "password", None, 64)
    return {"op": "find", "coll": "users", "filter": {"username": u, "password": p}}


def search(b, L):
    name, prog, min_gpa = b.get("name"), b.get("programme"), b.get("min_gpa")
    fields = b.get("fields", PUBLIC_FIELDS)
    filters = b.get("filters", {})
    if "L1" in L:
        only_keys(b, ["name", "programme", "min_gpa"])
        need_str(name, "name", None, 64, optional=True)
        if prog is not None and prog not in PROGRAMMES:
            raise Invalid("unknown programme")
        if min_gpa is not None and (type(min_gpa) not in (int, float) or not 0 <= min_gpa <= 4):
            raise Invalid("min_gpa must be a number 0-4")
        fields, filters = PUBLIC_FIELDS, {}
        name = re.escape(name) if name else None
    q = {}
    if name is not None:
        # insecure default: user string used as a raw regex; dict values pass straight through
        q["name"] = {"$regex": name, "$options": "i"} if isinstance(name, str) else name
    if prog is not None:
        q["programme"] = prog
    if min_gpa is not None:
        if "L2" in L and type(min_gpa) in (int, float):
            q["gpa"] = {"$gte": min_gpa}            # hardened: native operator
        else:
            q["$where"] = f"this.gpa >= {min_gpa}"   # insecure: string-built JavaScript
    if isinstance(filters, dict):
        q.update(filters)                             # insecure: "advanced filter" pass-through
    proj = {f: 1 for f in fields} if isinstance(fields, list) else None
    if proj is not None:
        proj["_id"] = 0
    return {"op": "find", "coll": "students", "filter": q, "projection": proj}


def update(b, L, session_sid):
    sid = b.get("student_id", session_sid)
    upd = b.get("updates", {})
    if "L1" in L:
        only_keys(b, ["student_id", "updates"])
        need_str(sid, "student_id", r"^S[0-9]{6}$", 7)
        if not isinstance(upd, dict) or not upd:
            raise Invalid("updates must be a non-empty object")
        only_keys(upd, UPDATABLE_FIELDS)
        pats = {"email": EMAIL_RE, "phone": PHONE_RE, "address": None}
        for k, v in upd.items():
            need_str(v, k, pats[k], 200)
    if not isinstance(upd, dict):
        raise Invalid("bad updates")
    # insecure default: raw update documents (with operators) are accepted as-is
    doc = upd if any(str(k).startswith("$") for k in upd) else {"$set": upd}
    return {"op": "update_many", "coll": "students", "filter": {"student_id": sid}, "update": doc}


def report(b, L):
    group_by = b.get("group_by", "programme")
    stages = b.get("stages", [])
    if "L1" in L:
        only_keys(b, ["group_by"])
        if group_by not in ("programme", "year", "status"):
            raise Invalid("group_by not allowed")
        stages = []
    if not isinstance(stages, list):
        raise Invalid("bad stages")
    pipe = [{"$group": {"_id": f"${group_by}", "n": {"$sum": 1}, "avg_gpa": {"$avg": "$gpa"}}}] + stages
    return {"op": "aggregate", "coll": "students", "pipeline": pipe}


def build(endpoint, body, L, session_sid=None):
    if "L1" in L:
        no_operators(body)
    if endpoint == "/login":
        return login(body, L)
    if endpoint == "/search":
        return search(body, L)
    if endpoint == "/profile/update":
        return update(body, L, session_sid)
    if endpoint == "/report":
        return report(body, L)
    raise Invalid("unknown endpoint")
