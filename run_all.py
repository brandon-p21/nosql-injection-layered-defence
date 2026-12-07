"""Orchestrates every experiment and writes CSV/JSON into results/.

python run_all.py attacks      # 8 configurations x 150 payloads
python run_all.py perf         # C0..C4 x 10/50/100 concurrent users
python run_all.py scale        # C0 and C4 at 10k / 100k / 500k records
"""
import csv
import json
import os
import signal
import subprocess
import sys
import time

import pandas as pd
import requests

import attack_runner
import payloads
from common import root_client, DB_NAME, STUDENT_SCHEMA, USER_SCHEMA
from workload import load_creds

MONGOD = "/opt/mdb/root/bin/mongod"
DBPATH, LOG = "/opt/mdb/data", "/opt/mdb/log/m.log"
BASE = "http://127.0.0.1:8000"

CONFIGS = {
    "C0": [], "C1": ["L1"], "C2": ["L1", "L2"], "C3": ["L1", "L2", "L3"], "C4": ["L1", "L2", "L3", "L4"],
    "A-L2only": ["L2"], "A-L3only": ["L3"], "A-L4only": ["L4"],
    "B-SAN": ["SAN"], "B-ML": ["BML"],
}


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def mongod(noscripting):
    sh("pkill -x mongod")
    for _ in range(50):
        if sh("pgrep -x mongod").returncode:
            break
        time.sleep(0.2)
    extra = "--noscripting" if noscripting else ""
    r = sh(f"{MONGOD} --dbpath {DBPATH} --auth --bind_ip 127.0.0.1 --fork --logpath {LOG} "
           f"--setParameter diagnosticDataCollectionEnabled=false {extra}")
    assert r.returncode == 0, r.stdout + r.stderr
    time.sleep(1)


def validators(on):
    db = root_client()[DB_NAME]
    for coll, schema in (("students", STUDENT_SCHEMA), ("users", USER_SCHEMA)):
        db.command("collMod", coll, validator={"$jsonSchema": schema} if on else {},
                   validationLevel="strict" if on else "off", validationAction="error")


APP = None


def start_app(layers):
    global APP
    stop_app()
    env = dict(os.environ, DEFENCES=",".join(layers),
               MODEL_PATH="iforest_c4.pkl" if "L1" in layers else "iforest_base.pkl")
    APP = subprocess.Popen(["gunicorn", "-w", "4", "-k", "gthread", "--threads", "8", "-b", "127.0.0.1:8000",
                            "--log-level", "warning", "app:app"], env=env, preexec_fn=os.setsid)
    for _ in range(100):
        try:
            requests.post(BASE + "/login", json={}, timeout=1)
            return
        except requests.RequestException:
            time.sleep(0.2)
    raise RuntimeError("app did not start")


def stop_app():
    global APP
    if APP:
        os.killpg(APP.pid, signal.SIGTERM)
        APP.wait()
        APP = None


def setup(layers):
    mongod("L2" in layers)
    validators("L2" in layers)
    start_app(layers)


def attacks():
    creds = load_creds()
    P = payloads.build(creds)
    with open("results/payloads.json", "w") as f:
        json.dump(P, f, indent=1, default=str)
    rows = []
    for name, layers in CONFIGS.items():
        setup(layers)
        rows += attack_runner.run(BASE, P, creds[0], name)
        print(name, "done", flush=True)
    stop_app()
    pd.DataFrame(rows).to_csv("results/attack_results.csv", index=False)


def locust(users, secs, tag):
    sh(f"locust -f locustfile.py --headless -u {users} -r {users} --run-time {secs}s --host {BASE} "
       f"--csv results/locust/{tag} --only-summary")
    df = pd.read_csv(f"results/locust/{tag}_stats.csv")
    agg = df[df["Name"] == "Aggregated"].iloc[0]
    work = df[~df["Name"].isin(["Aggregated", "setup_login"])]
    reqs = work["Request Count"].sum()
    fails = work["Failure Count"].sum()
    avg = (work["Average Response Time"] * work["Request Count"]).sum() / reqs
    return {"avg_ms": round(avg, 2), "p95_ms": float(agg["95%"]), "rps": round(reqs / secs, 1),
            "requests": int(reqs), "failures": int(fails), "failure_pct": round(100 * fails / reqs, 3)}


def perf(secs=30, reps=3):
    """Every configuration x 10/50/100 users, repeated `reps` times (order rotated per repetition)."""
    os.makedirs("results/locust", exist_ok=True)
    names = ["C0", "C1", "C2", "C3", "C4", "B-SAN", "B-ML"]
    out = []
    for rep in range(1, reps + 1):
        order = names[rep - 1:] + names[:rep - 1]
        for name in order:
            setup(CONFIGS[name])
            for u in (10, 50, 100):
                r = locust(u, secs, f"{name}_u{u}_r{rep}")
                out.append({"config": name, "users": u, "rep": rep, **r})
                print(out[-1], flush=True)
                pd.DataFrame(out).to_csv("results/perf_runs.csv", index=False)
    stop_app()
    df = pd.DataFrame(out)
    agg = df.groupby(["config", "users"]).agg(
        avg_ms=("avg_ms", "mean"), avg_ms_sd=("avg_ms", "std"), p95_ms=("p95_ms", "mean"),
        rps=("rps", "mean"), rps_sd=("rps", "std"), failure_pct=("failure_pct", "mean")).round(2).reset_index()
    agg.to_csv("results/perf.csv", index=False)


def scale(secs=30):
    os.makedirs("results/locust", exist_ok=True)
    out = []
    for n in (10000, 100000, 500000):
        mongod(False)
        validators(False)
        sh(f"python seed.py {n}")
        for name in ("C0", "C4"):
            setup(CONFIGS[name])
            r = locust(50, secs, f"scale_{name}_{n}")
            st = root_client()[DB_NAME].command("collStats", "students")
            out.append({"records": n, "config": name, "data_mb": round(st["size"] / 1e6, 1),
                        "index_mb": round(st["totalIndexSize"] / 1e6, 1), **r})
            print(out[-1], flush=True)
    stop_app()
    pd.DataFrame(out).to_csv("results/scale.csv", index=False)
    mongod(False)
    validators(False)
    sh("python seed.py 10000")


if __name__ == "__main__":
    {"attacks": attacks, "perf": perf, "scale": scale}[sys.argv[1]]()
