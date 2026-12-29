"""Database layer.

Uses MongoDB (pymongo) when reachable. Otherwise falls back to a tiny JSON-file
store with the same collection API subset, so the project runs anywhere.
"""
import json
import os
import shutil
import tempfile
import threading
import uuid

from config import Config


class _FallbackCollection:
    def __init__(self, store, name):
        self.store, self.name = store, name

    @property
    def _docs(self):
        return self.store.data.setdefault(self.name, [])

    @staticmethod
    def _match(doc, flt):
        return all(doc.get(k) == v for k, v in (flt or {}).items())

    def insert_one(self, doc):
        doc = dict(doc)
        doc.setdefault("_id", uuid.uuid4().hex)
        self._docs.append(doc)
        self.store.save()
        return doc["_id"]

    def insert_many(self, docs):
        for d in docs:
            d = dict(d)
            d.setdefault("_id", uuid.uuid4().hex)
            self._docs.append(d)
        self.store.save()

    def find(self, flt=None, sort=None, limit=0):
        out = [dict(d) for d in self._docs if self._match(d, flt)]
        if sort:
            key, direction = sort
            out.sort(key=lambda d: (d.get(key) is None, d.get(key)), reverse=direction < 0)
        return out[:limit] if limit else out

    def find_one(self, flt=None):
        r = self.find(flt, limit=1)
        return r[0] if r else None

    def update_one(self, flt, changes):
        for d in self._docs:
            if self._match(d, flt):
                d.update(changes.get("$set", {}))
                self.store.save()
                return True
        return False

    def count(self, flt=None):
        return len(self.find(flt))

    def delete_many(self, flt=None):
        self.store.data[self.name] = [d for d in self._docs if not self._match(d, flt)]
        self.store.save()


class _FallbackStore:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.path = self._resolve_writable_path(path)
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                self.data = json.load(f)
        else:
            self.data = {}

    @staticmethod
    def _resolve_writable_path(path):
        parent = os.path.dirname(path) or "."
        can_write = False
        if not os.environ.get("VERCEL"):
            try:
                os.makedirs(parent, exist_ok=True)
                probe = os.path.join(parent, f".write_test_{uuid.uuid4().hex}")
                with open(probe, "w", encoding="utf-8") as f:
                    f.write("")
                os.remove(probe)
                can_write = True
            except OSError:
                can_write = False
        if can_write:
            return path
        tmp_path = os.path.join(tempfile.gettempdir(), "cloud_guardian_fallback_db.json")
        if not os.path.exists(tmp_path) and os.path.exists(path):
            try:
                shutil.copy2(path, tmp_path)
            except OSError:
                pass
        return tmp_path

    def save(self):
        with self.lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump(self.data, f, default=str)

    def __getitem__(self, name):
        return _FallbackCollection(self, name)


class _MongoCollection:
    """Thin wrapper giving pymongo collections the same API as the fallback."""

    def __init__(self, col):
        self.col = col

    @staticmethod
    def _f(flt):
        flt = dict(flt or {})
        if isinstance(flt.get("_id"), str):
            # pyrefly: ignore[missing-import]
            from bson import ObjectId
            flt["_id"] = ObjectId(flt["_id"])
        return flt

    def insert_one(self, doc):
        return str(self.col.insert_one(dict(doc)).inserted_id)

    def insert_many(self, docs):
        if docs:
            self.col.insert_many([dict(d) for d in docs])

    def find(self, flt=None, sort=None, limit=0):
        cur = self.col.find(self._f(flt))
        if sort:
            cur = cur.sort(sort[0], sort[1])
        if limit:
            cur = cur.limit(limit)
        out = []
        for d in cur:
            d["_id"] = str(d["_id"])
            out.append(d)
        return out

    def find_one(self, flt=None):
        d = self.col.find_one(self._f(flt))
        if d:
            d["_id"] = str(d["_id"])
        return d

    def update_one(self, flt, changes):
        return self.col.update_one(self._f(flt), changes).matched_count > 0

    def count(self, flt=None):
        return self.col.count_documents(flt or {})

    def delete_many(self, flt=None):
        self.col.delete_many(self._f(flt))


class _MongoDB:
    def __init__(self, db):
        self.db = db
        indexes = [
            ("admins", "username", {"unique": True}),
            ("employees", "employee_id", {"unique": True}),
            ("employees", "username", {"unique": True}),
            ("employees", "email", {}),
            ("email_otps", "email", {"unique": True}),
            ("email_otps", "expires_at", {"expireAfterSeconds": 0}),
            ("login_security_states", "employee_id", {"unique": True}),
            ("stepup_challenges", "challenge_id", {"unique": True}),
            ("stepup_challenges", "expires_at", {"expireAfterSeconds": 0}),
            ("security_incidents", [("created_at", -1)], {}),
            ("remediation_plans", "incident_id", {}),
            ("approval_requests", "request_id", {"unique": True}),
            ("approval_requests", "expires_at", {"expireAfterSeconds": 0}),
            ("remediation_execution_logs", "incident_id", {}),
            ("recovery_verification", "incident_id", {}),
            ("security_audit_logs", [("created_at", -1)], {}),
            ("employee_login_records", "employee_id", {}),
            ("employee_logout_records", "employee_id", {}),
            ("attendance_history", [("employee_id", 1), ("date", -1)], {}),
            ("cloud_activity_logs", [("created_at", -1)], {}),
            ("cloud_activity_logs", "activity_type", {}),
            ("cloud_activity_logs", "employee_id", {}),
            ("cloud_activity_logs", "status", {}),
            ("cloud_activity_logs", "date", {}),
            ("threat_alerts", [("created_at", -1)], {}),
            ("threat_alerts", "userId", {}),
            ("threat_alerts", "status", {}),
            ("threat_alerts", "severity", {}),
            ("behaviour_baselines", "employee_id", {"unique": True}),
            ("behaviour_anomalies", [("created_at", -1)], {}),
            ("behaviour_anomalies", "employee_id", {}),
            ("behaviour_logs", [("user", 1), ("timestamp", 1)], {}),
            ("risk_assessments", "event_id", {"unique": True}),
            ("risk_assessments", "risk_level", {}),
            ("risk_assessments", "employee_id", {}),
            ("risk_assessments", "assessed_at", {}),
            ("events", "event_id", {}),
            ("events", "timestamp", {}),
            ("rate_limits", "key", {"unique": True}),
            ("cloud_config", "key", {"unique": True}),
            ("findings", "finding_id", {"unique": True}),
            ("employee_file_logs", "employee_id", {}),
            ("generated_reports", "report_id", {"unique": True}),
            ("generated_reports", [("created_at", -1)], {}),
            ("xai_chats", "chat_id", {"unique": True}),
            ("xai_chats", "assessment_id", {}),
            ("xai_chats", [("updated_at", -1)], {}),
        ]
        for col, keys, opts in indexes:
            try:
                self.db[col].create_index(keys, **opts)
            except Exception:
                pass

    def __getitem__(self, name):
        return _MongoCollection(self.db[name])


def get_db():
    """Return (db, backend_name)."""
    try:
        # pyrefly: ignore[missing-import]
        from pymongo import MongoClient
        kwargs = {"serverSelectionTimeoutMS": 10000}
        if Config.MONGO_URI.startswith("mongodb+srv://"):
            try:
                import certifi
                kwargs["tlsCAFile"] = certifi.where()
            except ImportError:
                pass
        client = MongoClient(Config.MONGO_URI, **kwargs)
        client.admin.command("ping")
        return _MongoDB(client[Config.MONGO_DB]), "mongodb"
    except Exception as exc:
        if not Config.ALLOW_FALLBACK_DB:
            raise
        import sys
        print(f"[DB WARNING] MongoDB unreachable ({exc}); using json-fallback store.", file=sys.stderr)
        return _FallbackStore(Config.FALLBACK_DB_FILE), "json-fallback"
