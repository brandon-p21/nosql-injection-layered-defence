"""Benign request generator, shared by Locust and by detector training."""
import csv
import random

from common import PROGRAMMES


def load_creds(path="creds.csv"):
    with open(path) as f:
        rows = list(csv.DictReader(f))
    students = [r for r in rows if r["student_id"]]
    return students


class Benign:
    def __init__(self, creds, seed=None):
        self.c = creds
        self.r = random.Random(seed)

    def login(self):
        u = self.r.choice(self.c)
        if self.r.random() < 0.1:   # mistyped password
            return {"username": u["username"], "password": u["password"][:-1] + "x"}
        return {"username": u["username"], "password": u["password"]}

    def search(self):
        r, body = self.r, {}
        name = r.choice(self.c)["name"]
        pick = r.random()
        if pick < 0.5:
            body["name"] = name.split()[r.choice([0, -1])][: r.randint(3, 8)]
        elif pick < 0.8:
            body["name"] = name
        if r.random() < 0.4:
            body["programme"] = r.choice(PROGRAMMES)
        if r.random() < 0.3 or not body:
            body["min_gpa"] = round(r.uniform(2.0, 3.9), 1)
        return body

    def update(self, me):
        r = self.r
        f = r.choice(["email", "phone", "address"])
        v = {"email": f"{me['username']}{r.randint(1, 99)}@mail.com",
             "phone": f"+60 1{r.randint(0, 9)}-{r.randint(100, 999)} {r.randint(1000, 9999)}",
             "address": f"{r.randint(1, 200)}, Jalan {r.choice(['SS15', 'PJS 11', 'Universiti', 'Bukit Jalil'])}, Selangor"}[f]
        return {"student_id": me["student_id"], "updates": {f: v}}

    def report(self):
        return {"group_by": self.r.choice(["programme", "year", "status"])}

    def any(self, me):
        p = self.r.random()
        if p < 0.15:
            return "/login", self.login()
        if p < 0.75:
            return "/search", self.search()
        if p < 0.95:
            return "/profile/update", self.update(me)
        return "/report", self.report()
