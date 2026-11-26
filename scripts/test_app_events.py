"""Run inside each app: docker compose exec -T web python < scripts/test_app_events.py
                         docker compose exec -T honeypot python < scripts/test_app_events.py

앱 보안 이벤트의 기록 위치·필드·민감 정보 미기록을 검사한다.
실제 /data·/files를 건드리지 않도록 앱을 불러오기 전에 DB·파일 경로를 /tmp(tmpfs)의 임시 경로로 바꾼다.
컨테이너의 SERVICE_NAME(web 또는 honeypot)에 맞는 시드 비밀번호로 검사한다.
"""
import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest

from services import db, events

TMP = tempfile.mkdtemp(dir="/tmp")
os.makedirs(TMP + "/files")
db.DB_PATH, db.FILES_DIR, events.DB_PATH = TMP + "/app.sqlite3", TMP + "/files", TMP + "/events.sqlite3"

with contextlib.redirect_stdout(io.StringIO()):
    from services import app as appmod  # noqa: E402  (경로를 바꾼 뒤에 불러와야 임시 DB에 시드된다)

SERVICE = os.environ["SERVICE_NAME"]
GATEWAY = os.environ["TRUSTED_GATEWAY"]
PW = db.SEED_PASSWORDS[SERVICE]
SECRET = "pw-must-not-be-logged-7f3a"   # 로그·이벤트 DB 어디에도 나오면 안 되는 값


class AppEventTest(unittest.TestCase):
    def setUp(self):
        self.out = io.StringIO()
        self.client = appmod.app.test_client()

    def call(self, method, path, **kw):
        with contextlib.redirect_stdout(self.out):
            return getattr(self.client, method)(path, environ_base={"REMOTE_ADDR": GATEWAY},
                                                headers={"X-Forwarded-For": "198.51.100.20",
                                                         "X-Request-ID": "b" * 32}, **kw)

    def login(self, username, password):
        self.call("post", "/logout")
        return self.call("post", "/login", data={"username": username, "password": password})

    def rows(self, event_type):
        with contextlib.closing(sqlite3.connect(events.DB_PATH)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute(
                "SELECT * FROM events WHERE event_type = ? ORDER BY id", (event_type,))]

    def test_login_events(self):
        before = len(self.rows("login_attempt"))
        self.login("prof1", PW["prof1"])
        self.login("prof1", SECRET)                 # 실패
        self.login("admin'--", SECRET)              # SQL Injection 우회
        self.login("'", SECRET)                     # SQL 오류
        ok, fail, sqli, error = self.rows("login_attempt")[before:]
        self.assertEqual((ok["auth_result"], ok["result"], ok["account"], ok["role"]),
                         ("success", "ok", "prof1", "professor"))
        self.assertEqual((ok["service"], ok["source_ip"], ok["request_id"]), (SERVICE, "198.51.100.20", "b" * 32))
        self.assertEqual(fail["auth_result"], "fail")
        self.assertEqual((sqli["auth_result"], sqli["result"], sqli["account"], sqli["summary"]),
                         ("success", "account_mismatch", "admin", "admin'--"))
        self.assertEqual(error["auth_result"], "error")
        self.assertNoSecret()

    def test_access_denied(self):
        self.login("stu2", PW["stu2"])
        self.assertEqual(self.call("post", "/grades/1", data={"score": "100"}).status_code, 403)
        last = self.rows("access_denied")[-1]
        self.assertEqual((last["role"], last["status"], last["path"]), ("student", 403, "/grades/1"))

    def test_grade_changed(self):
        self.login("prof1", PW["prof1"])
        before = len(self.rows("grade_changed"))
        self.call("post", "/grades/2", data={"score": "80"})
        self.call("post", "/grades/2", data={"score": "100 WHERE 1=1 --"})   # 전체 변경
        self.call("post", "/grades/2", data={"score": "x"})                 # SQL 오류
        new = self.rows("grade_changed")[before:]
        self.assertEqual((new[0]["target"], new[0]["old_value"], new[0]["new_value"]), ("stu2/SEC101", "72", "80"))
        self.assertEqual(sorted(r["target"] for r in new[1:3]), ["stu1/SEC101", "stu2/SEC101"])
        self.assertEqual((new[3]["result"], new[3]["target"]), ("error", "grade:2"))
        self.assertEqual(len(new), 4)
        db.reset_db(SERVICE)    # 다른 검사가 시드 점수를 쓰도록 되돌린다

    def test_file_downloaded_and_post_created(self):
        self.login("stu2", PW["stu2"])
        # 임시 파일 경로(/tmp/.../files) 기준으로 /etc/passwd에 닿도록 ../를 충분히 붙인다
        traversal = "../../../../etc/passwd"
        for name in ("syllabus.txt", traversal, "nope.txt"):
            self.call("get", "/files/download", query_string={"name": name})
        results = [(r["summary"], r["result"]) for r in self.rows("file_downloaded")[-3:]]
        self.assertEqual(results, [("syllabus.txt", "success"), (traversal, "success"),
                                   ("nope.txt", "not_found")])
        self.call("post", "/board/write", data={"title": "이의 신청", "content": "<script>x</script>" + "y" * 300})
        post = self.rows("post_created")[-1]
        self.assertTrue(post["target"].startswith("post:"))
        self.assertEqual(len(post["summary"]), events.SUMMARY_LIMIT)

    def test_honeypot_activity_only_on_honeypot(self):
        self.call("get", "/login")
        activity = self.rows("honeypot_activity")
        if SERVICE == "honeypot":
            self.assertTrue(activity and activity[-1]["action"] == "auth.login")
        else:
            self.assertEqual(activity, [])

    def test_events_survive_db_reset(self):
        self.login("prof1", PW["prof1"])
        count = len(self.rows("login_attempt"))
        db.reset_db(SERVICE)
        self.assertEqual(len(self.rows("login_attempt")), count)

    def test_unknown_or_sensitive_field_rejected(self):
        with self.assertRaises(ValueError):
            events.record("login_attempt", environ={}, service=SERVICE, password=SECRET)

    def test_migration_adds_columns_to_old_db(self):
        old = TMP + "/old.sqlite3"
        with contextlib.closing(sqlite3.connect(old)) as conn:
            conn.executescript(events.SCHEMA)       # 앱 이벤트 컬럼이 추가되기 전 형태의 DB
        path, events.DB_PATH = events.DB_PATH, old
        try:
            events.init()
            with contextlib.closing(sqlite3.connect(old)) as conn:
                columns = {r[1] for r in conn.execute("PRAGMA table_info(events)")}
        finally:
            events.DB_PATH = path
        self.assertTrue(set(events.ADDED_COLUMNS) <= columns)

    def assertNoSecret(self):
        stored = json.dumps([self.rows(t) for t in ("login_attempt", "honeypot_activity")], ensure_ascii=False)
        self.assertNotIn(SECRET, self.out.getvalue())
        self.assertNotIn(SECRET, stored)


if __name__ == "__main__":
    unittest.main(verbosity=2)
