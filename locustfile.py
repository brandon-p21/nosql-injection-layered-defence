"""Benign workload for latency / throughput measurement (Locust)."""
import random

from locust import FastHttpUser, task, between, events

from workload import Benign, load_creds

CREDS = load_creds()
STAFF = {"username": "registrar", "password": "Reg!strar2026x"}


class Student(FastHttpUser):
    wait_time = between(0.05, 0.25)

    def on_start(self):
        self.gen = Benign(CREDS, random.randint(0, 10**9))
        self.me = self.gen.r.choice(CREDS)
        r = self.client.post("/login", json={"username": self.me["username"], "password": self.me["password"]},
                             name="setup_login")
        self.tok = r.json()["token"]
        self.staff_tok = self.client.post("/login", json=STAFF, name="setup_login").json()["token"]

    @task
    def act(self):
        ep, body = self.gen.any(self.me)
        tok = self.staff_tok if ep == "/report" else self.tok
        ok_codes = (200, 401) if ep == "/login" else (200,)
        with self.client.post(ep, json=body, headers={"X-Token": tok}, name=ep, catch_response=True) as r:
            if r.status_code in ok_codes and not (ep == "/login" and r.status_code == 401
                                                  and body["password"] == self.me.get("password")):
                r.success()
            else:
                r.failure(f"{r.status_code}: {r.text[:80]}")
