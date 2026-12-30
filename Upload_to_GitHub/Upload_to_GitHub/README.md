# A Layered Defence Framework Against NoSQL Injection in MongoDB

Code, data and raw results for the SEG2102 Database Management Systems research paper
*A Layered Defence Framework Against NoSQL Injection in MongoDB: Combining Input Validation,
Schema Enforcement, Role-Based Access Control and Query-Log Anomaly Detection* (Sunway University, 2026).

Everything needed to reproduce every table and figure in the paper is in this repository.

## Video demo
**YouTube:** [Watch the demo](https://youtu.be/OrUVz9BaskI)

## What the project does

A small university student portal (login, student search, profile update, staff report) is built with
Python Flask and MongoDB 8.0 and filled with synthetic students. It is attacked with 150 NoSQL injection
payloads in five families. Four defence layers are added one at a time and compared with two existing
solutions:

| ID | Defence |
| --- | --- |
| L1 | Input validation (reject `$`/dotted keys, strict types, field whitelists, regex escaping) |
| L2 | `$jsonSchema` validators + `mongod --noscripting` + native operators instead of `$where` |
| L3 | Least-privilege accounts, read-only PII-free view, ownership and staff-only checks |
| L4 | Isolation Forest on the shape of each MongoDB operation (query-log anomaly detection) |
| B-SAN | Baseline: operator sanitiser (express-mongo-sanitize / mongo-sanitize behaviour) |
| B-ML | Baseline: reproduction of the feature-based ML detector of Matholia & Adedayo (2026) |

## Files

| File / folder | Purpose |
| --- | --- |
| `common.py` | Connection settings, MongoDB schema validators, account names |
| `seed.py` | Generates students with Faker, creates roles, accounts and the `students_public` view |
| `querybuild.py` | Turns a request into a MongoDB operation; contains the vulnerable paths and the L1/L2 fixes |
| `app.py` | Flask portal. `DEFENCES=L1,L2,L3,L4` (or `SAN`, `BML`) switches layers on |
| `detector.py` | L4 feature extraction (20 features) and fast Isolation Forest scorer |
| `train_detector.py` | Fits and evaluates the Isolation Forest (`base` and `c4` modes) |
| `payloads.py` | The 150 attack payloads |
| `attack_runner.py` | Sends payloads and judges success from responses and a before/after database diff |
| `workload.py`, `locustfile.py` | Benign traffic generator and Locust load test |
| `run_all.py` | Runs all experiments: `attacks`, `perf`, `scale` |
| `baseline/baseline_ml.py` | Reproduces the base study's detector on NoSQLiM811 and tests it on our traffic |
| `baseline/NoSQLiM811_dataset.csv` | Base study dataset (CC BY 4.0, doi:10.17632/d3kc8mm247.1) |
| `results/` | Raw outputs used in the paper (CSV/JSON) |
| `figures/` | Figures used in the paper |
| `make_figures.py` | Draws the result charts from the saved files in `results/` (MongoDB not needed) |
| `Screenshots/` | The portal and database running on Windows, including the attack and defence demo |

## How to reproduce

Tested on Ubuntu Linux with Python 3.13 and MongoDB Community Server 8.0.23 (2 vCPU, 8 GB RAM).
On Windows, use WSL (Windows Subsystem for Linux).

1. Install MongoDB 8.0 and start it once **without** authentication, then create the admin user:
   ```
   mongosh --eval "db.getSiblingDB('admin').createUser({user:'root', pwd:'rootpw', roles:['root']})"
   ```
2. Install the Python packages: `pip install -r requirements.txt`
3. Edit `MONGOD`, `DBPATH` and `LOG` at the top of `run_all.py` to point to your MongoDB install.
4. Seed the database and train the models:
   ```
   python seed.py 10000
   python train_detector.py base
   python train_detector.py c4
   cd baseline && python baseline_ml.py && cd ..
   ```
5. Run the experiments (they write to `results/`):
   ```
   python run_all.py attacks    # 10 configurations x 150 payloads
   python run_all.py perf       # 7 configurations x 10/50/100 users x 3 repetitions
   python run_all.py scale      # C0 and C4 at 10k / 100k / 500k records
   ```

`run_all.py` restarts `mongod` with `--auth` (and `--noscripting` when L2 is on), so stop any other
MongoDB instance first. The baseline portal (C0) is deliberately vulnerable: run it on localhost only.

## Main results (10,000 records)

| Configuration | Payloads blocked |
| --- | --- |
| C0 no defence | 11.3% |
| C1 L1 | 95.3% |
| C3 L1+L2+L3 | 100% |
| C4 L1+L2+L3+L4 | 100% |
| B-SAN sanitiser | 55.3% |
| B-ML reproduced detector | 63.3% |

See the paper and `results/` for latency, throughput, integrity, access-control and scalability results.

## Credits

The baseline detector and dataset come from H. Matholia and O. M. Adedayo,
https://github.com/research-dedseclab/MongoDB-Injection-Detection (dataset CC BY 4.0).
