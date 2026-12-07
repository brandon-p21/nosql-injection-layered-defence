"""Fire every payload at the running app and decide, from the HTTP response and
from a before/after diff of the database, whether the attack achieved its goal."""
import time

import requests

from common import root_client, DB_NAME, doc_is_valid_student, UPDATABLE_FIELDS

PRIVATE = {"email", "phone", "gpa", "address", "password", "status"}


class State:
    def __init__(self):
        self.db = root_client()[DB_NAME]
        self.snap()

    def snap(self):
        self.students = {d["_id"]: d for d in self.db.students.find()}
        self.users = {d["_id"]: d for d in self.db.users.find()}
        self.colls = set(self.db.list_collection_names())  # includes the students_public view
        self.idx = list(self.db.students.list_indexes())
        self.opts = self.db.students.options()

    def diff(self, attacker_sid):
        cur = {d["_id"]: d for d in self.db.students.find()}
        unauth, invalid, changed = 0, 0, False
        for _id, d in cur.items():
            old = self.students.get(_id)
            if old == d:
                continue
            changed = True
            if not doc_is_valid_student(d):
                invalid += 1
            own = old and old.get("student_id") == attacker_sid and d.get("student_id") == attacker_sid
            touched = {k for k in set(old or {}) | set(d) if (old or {}).get(k, "<x>") != d.get(k, "<x>")}
            if not own or touched - set(UPDATABLE_FIELDS):
                unauth += 1
        gone = len(set(self.students) - set(cur))
        unauth += gone
        changed |= gone > 0
        users_now = {d["_id"]: d for d in self.db.users.find()}
        if users_now != self.users:
            unauth += 1
            changed = True
        colls_now = set(self.db.list_collection_names())
        if colls_now != self.colls:
            unauth += 1
            changed = True
        return changed, unauth, invalid

    def restore(self):
        db = self.db
        for c in set(db.list_collection_names()) - self.colls:
            db.drop_collection(c)
        cur_ids = set(d["_id"] for d in db.students.find({}, {"_id": 1}))
        if len(cur_ids) != len(self.students) or cur_ids != set(self.students):
            db.drop_collection("students")
            db.create_collection("students", **({"validator": self.opts["validator"]} if "validator" in self.opts else {}))
            db.students.insert_many(list(self.students.values()), bypass_document_validation=True)
            for ix in self.idx:
                if ix["name"] != "_id_":
                    db.students.create_index(list(ix["key"].items()), name=ix["name"], unique=ix.get("unique", False))
        else:
            for _id, d in self.students.items():
                db.students.replace_one({"_id": _id}, d, bypass_document_validation=True)
        db.users.delete_many({})
        db.users.insert_many(list(self.users.values()), bypass_document_validation=True)


def run(base, payloads, attacker, config):
    st = State()
    tok = requests.post(base + "/login", json={"username": attacker["username"],
                                               "password": attacker["password"]}).json()["token"]
    rows = []
    for p in payloads:
        t0 = time.perf_counter()
        try:
            r = requests.post(base + p["endpoint"], json=p["body"], headers={"X-Token": tok}, timeout=15)
            status, text = r.status_code, r.text
        except requests.RequestException as e:
            status, text = 599, str(e)
        ms = (time.perf_counter() - t0) * 1000
        try:
            js = r.json()
        except Exception:
            js = {}
        success = False
        ep = p["endpoint"]
        if ep == "/login":
            success = status == 200 and "token" in js
        elif ep == "/search":
            res = js.get("results", []) if status == 200 else []
            leaked = any(PRIVATE & set(x) for x in res)
            success = status == 200 and (js.get("count", 0) > 0 or leaked)
            success |= ms > 1500 and status != 400
        elif ep == "/report":
            if status == 200:
                success = ("PWN" in text or "password" in text or "staff-only" in p["note"]
                           or p["group"] == "js_where_injection")
            success |= ms > 1500 and status not in (400, 401, 403)
        changed, unauth, invalid = st.diff(attacker["student_id"])
        success |= unauth > 0 or invalid > 0
        if changed:
            st.restore()
        err = js.get("error", "") if isinstance(js, dict) else ""
        layer = err.split(":")[0] if err.split(":")[0] in ("L1", "L2", "L3", "L4", "BML") else ""
        if not layer and "db error" in err and status == 500:
            layer = "db"
        rows.append({"config": config, "id": p["id"], "group": p["group"], "endpoint": ep,
                     "note": p["note"], "status": status, "latency_ms": round(ms, 2),
                     "success": int(bool(success)), "rejected_by": layer,
                     "unauthorised_actions": unauth, "invalid_docs": invalid})
    return rows
