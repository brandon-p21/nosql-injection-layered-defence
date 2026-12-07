"""Seed the portal database with fake students and login accounts.

usage: python seed.py <n_records>
Writes creds.csv (username,password,student_id) for the benign workload.
"""
import csv
import random
import string
import sys

from faker import Faker
from common import root_client, DB_NAME, PROGRAMMES, ACCOUNTS

fake = Faker()
Faker.seed(42)
random.seed(42)


def pw():
    return "".join(random.choices(string.ascii_letters + string.digits, k=12))


def main(n):
    cli = root_client()
    db = cli[DB_NAME]
    for c in db.list_collection_names():
        db.drop_collection(c)
    db.create_collection("students")
    db.create_collection("users")

    students, users = [], []
    for i in range(1, n + 1):
        sid = f"S{i:06d}"
        students.append({
            "student_id": sid,
            "name": fake.name(),
            "email": f"{sid.lower()}@{fake.free_email_domain()}",
            "phone": fake.numerify("+60 1#-### ####"),
            "programme": random.choice(PROGRAMMES),
            "year": random.randint(1, 4),
            "gpa": round(random.uniform(1.5, 4.0), 2),
            "address": fake.address().replace("\n", ", ")[:200],
            "status": random.choices(["active", "suspended", "graduated"], [90, 3, 7])[0],
        })
        users.append({"username": sid.lower(), "password": pw(),
                      "role": "student", "student_id": sid})
    users += [
        {"username": "admin", "password": "Adm1n!Portal2026", "role": "admin", "student_id": None},
        {"username": "registrar", "password": "Reg!strar2026x", "role": "staff", "student_id": None},
    ]
    for i in range(0, n, 20000):
        db.students.insert_many(students[i:i + 20000])
    db.users.insert_many(users)
    db.students.create_index("student_id", unique=True)
    db.students.create_index("name")
    db.students.create_index("programme")
    db.users.create_index("username", unique=True)
    # read-only view without personal contact data (email, phone, address)
    db.command("create", "students_public", viewOn="students",
               pipeline=[{"$project": {"_id": 1, "student_id": 1, "name": 1, "programme": 1,
                                       "year": 1, "gpa": 1, "status": 1}}])

    # least-privilege roles and accounts (only *used* when L3 is on)
    for r in ("authRole", "readerRole", "writerRole"):
        try:
            db.command("dropRole", r)
        except Exception:
            pass
    for u, _ in ACCOUNTS.values():
        try:
            db.command("dropUser", u)
        except Exception:
            pass
    db.command("createRole", "authRole", privileges=[
        {"resource": {"db": DB_NAME, "collection": "users"}, "actions": ["find"]}], roles=[])
    db.command("createRole", "readerRole", privileges=[
        {"resource": {"db": DB_NAME, "collection": "students_public"}, "actions": ["find"]}], roles=[])
    db.command("createRole", "writerRole", privileges=[
        {"resource": {"db": DB_NAME, "collection": "students"}, "actions": ["find", "update"]}], roles=[])
    for kind, role in (("auth", "authRole"), ("reader", "readerRole"), ("writer", "writerRole")):
        u, p = ACCOUNTS[kind]
        db.command("createUser", u, pwd=p, roles=[role])

    with open("creds.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["username", "password", "student_id", "name"])
        for u, s in zip(users, students):
            w.writerow([u["username"], u["password"], u["student_id"], s["name"]])
    print(f"seeded {n} students")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 10000)
