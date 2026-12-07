"""Shared settings, schema and helpers for the NoSQL-injection testbed."""
import os
import re
from pymongo import MongoClient

MONGO_HOST = os.environ.get("MONGO_HOST", "127.0.0.1:27017")
ROOT_USER, ROOT_PW = "root", "rootpw"
DB_NAME = "portal"

# Least-privilege accounts used when L3 is enabled
ACCOUNTS = {
    "auth":   ("portal_auth",   "authpw"),    # find on users only
    "reader": ("portal_reader", "readerpw"),  # find on students only
    "writer": ("portal_writer", "writerpw"),  # find + update on students only
}

PROGRAMMES = [
    "Information Systems", "Computer Science", "Software Engineering",
    "Data Science", "Business Analytics", "Cyber Security",
    "Accounting", "Psychology",
]
PUBLIC_FIELDS = ["student_id", "name", "programme", "year"]
UPDATABLE_FIELDS = ["email", "phone", "address"]

EMAIL_RE = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
PHONE_RE = r"^\+?[0-9 ()-]{7,20}$"

# MongoDB $jsonSchema validator (L2)
STUDENT_SCHEMA = {
    "bsonType": "object",
    "required": ["student_id", "name", "email", "phone", "programme",
                 "year", "gpa", "address", "status"],
    "additionalProperties": False,
    "properties": {
        "_id": {"bsonType": "objectId"},
        "student_id": {"bsonType": "string", "pattern": r"^S[0-9]{6}$"},
        "name": {"bsonType": "string", "minLength": 1, "maxLength": 100},
        "email": {"bsonType": "string", "pattern": EMAIL_RE, "maxLength": 120},
        "phone": {"bsonType": "string", "pattern": PHONE_RE},
        "programme": {"enum": PROGRAMMES},
        "year": {"bsonType": "int", "minimum": 1, "maximum": 4},
        "gpa": {"bsonType": ["double", "int"], "minimum": 0, "maximum": 4},
        "address": {"bsonType": "string", "minLength": 1, "maxLength": 200},
        "status": {"enum": ["active", "suspended", "graduated"]},
    },
}
USER_SCHEMA = {
    "bsonType": "object",
    "required": ["username", "password", "role"],
    "additionalProperties": False,
    "properties": {
        "_id": {"bsonType": "objectId"},
        "username": {"bsonType": "string", "pattern": r"^[a-z0-9_]{3,32}$"},
        "password": {"bsonType": "string", "minLength": 8},
        "role": {"enum": ["student", "staff", "admin"]},
        "student_id": {"bsonType": ["string", "null"]},
    },
}


def root_client():
    return MongoClient(f"mongodb://{ROOT_USER}:{ROOT_PW}@{MONGO_HOST}/?authSource=admin")


def account_client(kind):
    u, p = ACCOUNTS[kind]
    return MongoClient(f"mongodb://{u}:{p}@{MONGO_HOST}/?authSource={DB_NAME}",
                       maxPoolSize=50)


def doc_is_valid_student(d):
    """Pure-Python mirror of STUDENT_SCHEMA, used to count invalid documents."""
    allowed = set(STUDENT_SCHEMA["properties"])
    if set(d) - allowed:
        return False
    for f in STUDENT_SCHEMA["required"]:
        if f not in d:
            return False
    s = lambda v: isinstance(v, str)
    return bool(s(d["student_id"]) and re.match(r"^S[0-9]{6}$", d["student_id"])
            and s(d["name"]) and 1 <= len(d["name"]) <= 100
            and s(d["email"]) and re.match(EMAIL_RE, d["email"])
            and s(d["phone"]) and re.match(PHONE_RE, d["phone"])
            and d["programme"] in PROGRAMMES
            and type(d["year"]) is int and 1 <= d["year"] <= 4
            and type(d["gpa"]) in (int, float) and 0 <= d["gpa"] <= 4
            and s(d["address"]) and 1 <= len(d["address"]) <= 200
            and d["status"] in ("active", "suspended", "graduated"))
