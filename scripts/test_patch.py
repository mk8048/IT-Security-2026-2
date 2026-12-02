"""Run against the patched Flask app and WAF rules in an isolated Python container.

The test client exercises the app directly and uses disposable SQLite and file storage.
"""

import contextlib
import hashlib
import io
import os
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from werkzeug.security import check_password_hash, generate_password_hash

import db
import events
import waf

TEMP = tempfile.TemporaryDirectory(prefix="security-lab-patch-")
unittest.addModuleCleanup(TEMP.cleanup)
ROOT = Path(TEMP.name)
FILES = ROOT / "files"
FILES.mkdir()

os.environ.update(SERVICE_NAME="web", TRUSTED_GATEWAY="192.0.2.20", DEMO_RESET_ENABLED="0")
db.DB_PATH = str(ROOT / "app.sqlite3")
db.FILES_DIR = str(FILES)
events.DB_PATH = str(ROOT / "events.sqlite3")

from app import app

app.config["TESTING"] = True


class FormTokenParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.token = None

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "input" and attributes.get("name") == "csrf_token":
            self.token = attributes.get("value")


class PatchTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.files = self.root / "files"
        self.files.mkdir()
        self.enterContext(patch.object(db, "DB_PATH", str(self.root / "app.sqlite3")))
        self.enterContext(patch.object(db, "FILES_DIR", str(self.files)))
        self.enterContext(patch.object(events, "DB_PATH", str(self.root / "events.sqlite3")))
        self.addCleanup(setattr, app, "secret_key", app.secret_key)
        app.secret_key = db.init_db("web")
        events.init()
        self.client = app.test_client()
        self.output = io.StringIO()

    def call(self, method, path, **kwargs):
        with contextlib.redirect_stdout(self.output):
            return self.client.open(
                path,
                method=method,
                environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]},
                headers={"X-Forwarded-For": "198.51.100.20", "X-Request-ID": "b" * 32},
                **kwargs,
            )

    def post(self, path, form_path, **data):
        form = self.call("GET", form_path)
        self.assertEqual(form.status_code, 200)
        parser = FormTokenParser()
        parser.feed(form.get_data(as_text=True))
        self.assertTrue(parser.token, f"Missing CSRF token on {form_path}")
        return self.call("POST", path, data={**data, "csrf_token": parser.token})

    def query(self, sql, params=()):
        with contextlib.closing(db.connect()) as conn:
            return conn.execute(sql, params).fetchall()

    def latest_event(self, event_type):
        with contextlib.closing(events.connect()) as conn:
            return conn.execute(
                "SELECT * FROM events WHERE event_type = ? ORDER BY id DESC LIMIT 1", (event_type,)
            ).fetchone()

    def login(self, username, password=None):
        if password is None:
            password = db.SEED_PASSWORDS["web"][username]
        return self.post("/login", "/login", username=username, password=password)

    def test_login_accepts_seeded_account_and_rejects_wrong_password(self):
        password = "invalid-demo-pass"
        rejected = self.login("stu2", password)
        self.assertEqual(rejected.status_code, 401)
        self.assertNotIn(password, rejected.get_data(as_text=True))
        self.assertNotIn("CSRF 토큰 발급됨", rejected.get_data(as_text=True))
        self.assertNotIn(password, self.output.getvalue())
        unknown = self.login("o'connor", password)
        self.assertEqual(unknown.status_code, 401)
        self.assertNotIn("SELECT", unknown.get_data(as_text=True))
        self.assertEqual(len(self.query("SELECT id FROM sessions")), 0)
        failed_event = self.latest_event("login_attempt")
        self.assertEqual((failed_event["auth_result"], failed_event["status"]), ("fail", 401))

        self.assertEqual(self.login("stu2").status_code, 302)
        own_grades = self.call("GET", "/grades")
        self.assertEqual(own_grades.status_code, 200)
        grades_page = own_grades.get_data(as_text=True)
        self.assertIn("SEC101", grades_page)
        self.assertIn("CSRF 토큰 발급됨", grades_page)
        token = FormTokenParser()
        token.feed(grades_page)
        self.assertTrue(token.token)
        self.assertTrue(f"<code>{token.token}</code>" in grades_page, "Displayed and submitted CSRF token must match")
        stored, = self.query("SELECT password FROM users WHERE username = ?", ("stu2",))
        self.assertTrue(check_password_hash(stored["password"], db.SEED_PASSWORDS["web"]["stu2"]))
        success_event = self.latest_event("login_attempt")
        self.assertEqual((success_event["auth_result"], success_event["account"]), ("success", "stu2"))

    def test_signup_persists_hashed_password(self):
        password = "fixture's-password"
        response = self.post(
            "/signup",
            "/signup",
            username="new_student",
            password=password,
            name="회귀 검증 학생",
        )
        self.assertEqual(response.status_code, 302)
        stored, = self.query("SELECT password, role FROM users WHERE username = ?", ("new_student",))
        self.assertEqual(stored["role"], "student")
        self.assertNotEqual(stored["password"], password)
        self.assertTrue(check_password_hash(stored["password"], password))
        self.assertEqual(self.login("new_student", password).status_code, 302)

    def test_professor_can_change_password(self):
        self.assertEqual(self.login("prof1").status_code, 302)
        self.assertEqual(self.post("/password/change", "/password/change",
                                   current_password="prof-pass", new_password="prof-new-pass",
                                   new_password_confirmation="prof-new-pass").status_code, 302)
        stored, = self.query("SELECT password FROM users WHERE username = 'prof1'")
        self.assertTrue(check_password_hash(stored["password"], "prof-new-pass"))
        self.assertEqual(self.login("prof1", "wrong-pass").status_code, 401)
        self.assertEqual(self.login("prof1", "prof-new-pass").status_code, 302)
        self.assertEqual(self.post("/password/change", "/password/change",
                                   current_password="prof-new-pass", new_password="123",
                                   new_password_confirmation="123").status_code, 400)

    def test_legacy_database_is_upgraded_without_losing_account_or_grade(self):
        password = "legacy-fixture-pass"
        token_hash = hashlib.sha256(b"old-session-fixture").hexdigest()
        previous_path = db.DB_PATH
        self.addCleanup(setattr, db, "DB_PATH", previous_path)
        db.DB_PATH = str(self.root / "legacy.sqlite3")
        with contextlib.closing(db.connect()) as conn, conn:
            conn.executescript(db.SCHEMA)
            conn.execute("DROP TABLE post_attachments")
            conn.execute("DROP TABLE app_secrets")
            conn.executemany(
                "INSERT INTO users (id, username, password, name, role) VALUES (?, ?, ?, ?, ?)",
                [
                    (7, "legacy_prof", "legacy-prof-fixture", "기존 교수", "professor"),
                    (9, "legacy_user", password, "기존 학생", "student"),
                ],
            )
            conn.execute("INSERT INTO courses (code, title, professor_id) VALUES ('OLD101', '기존 과목', 7)")
            conn.execute("INSERT INTO grades (student_id, course_id, score) VALUES (9, 1, 77)")
            conn.execute(
                "INSERT INTO posts (id, author_id, title, content) VALUES (4, 7, ?, ?)",
                (
                    "기존 공지",
                    '기존 안내<br><br>첨부파일: <a href="/files/download?name=legacy-note.txt">legacy-note.txt</a>',
                ),
            )
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, 9, '2099-01-01 00:00:00')",
                (token_hash,),
            )
        (self.files / "legacy-note.txt").write_text("legacy file")

        app.secret_key = db.init_db("web")
        stored, = self.query("SELECT id, password FROM users WHERE username = ?", ("legacy_user",))
        self.assertEqual(stored["id"], 9)
        self.assertNotEqual(stored["password"], password)
        self.assertTrue(check_password_hash(stored["password"], password))
        self.assertEqual(self.query("SELECT score FROM grades WHERE student_id = 9")[0][0], 77)
        self.assertFalse(self.query(
            "SELECT id FROM sessions WHERE token_hash = ? AND revoked_at IS NULL", (token_hash,)
        ))
        self.assertEqual(db.init_db("web"), app.secret_key)
        self.assertEqual(self.query("SELECT password FROM users WHERE id = 9")[0][0], stored["password"])
        self.assertEqual(self.login("legacy_user", password).status_code, 302)
        notice = self.call("GET", "/board/4").get_data(as_text=True)
        self.assertIn("기존 안내", notice)
        self.assertIn('href="/files/download?name=legacy-note.txt"', notice)
        with self.call("GET", "/files/download", query_string={"name": "legacy-note.txt"}) as response:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.data, b"legacy file")

    def test_existing_admin_login_and_session_are_disabled(self):
        self.addCleanup(setattr, db, "DB_PATH", db.DB_PATH)
        db.DB_PATH = str(self.root / "before-role-change.sqlite3")
        token = "legacy-admin-session-fixture"
        password = "legacy-admin-password-fixture"
        old_schema = db.SCHEMA.replace("CHECK (role IN ('student', 'professor'))",
                                       "CHECK (role IN ('student', 'professor', 'admin'))")
        with contextlib.closing(db.connect()) as conn, conn:
            conn.executescript(old_schema)
            conn.execute("PRAGMA user_version = 1")
            db.seed(conn, "web")
            admin_id = conn.execute(
                "INSERT INTO users (username, password, name, role) VALUES (?, ?, ?, 'admin')",
                ("legacy_admin", generate_password_hash(password), "기존 관리자"),
            ).lastrowid
            conn.execute("INSERT INTO posts (author_id, title, content) VALUES (?, '이전 공지', '이전 내용')",
                         (admin_id,))
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, '2099-01-01 00:00:00')",
                (hashlib.sha256(token.encode()).hexdigest(), admin_id),
            )

        app.secret_key = db.init_db("web")
        self.assertEqual(self.login("legacy_admin", password).status_code, 401)
        self.client.set_cookie("session_token", token)
        self.assertEqual(self.call("GET", "/").headers.get("Location"), "/login")
        self.assertEqual(self.call("GET", "/admin/events").status_code, 403)
        self.client.delete_cookie("session_token")
        self.assertEqual(self.login("prof1").status_code, 302)
        console = self.call("GET", "/admin/security")
        self.assertEqual(console.status_code, 200)
        self.assertNotIn("legacy_admin", console.get_data(as_text=True))
        self.assertEqual(self.query("SELECT author_id FROM posts WHERE title = '이전 공지'")[0][0], admin_id)

    def test_upgrade_repairs_plaintext_after_legacy_reset(self):
        self.assertEqual(self.login("prof1").status_code, 302)
        with contextlib.closing(db.connect()) as conn, conn:
            professor_hash = conn.execute("SELECT password FROM users WHERE username = 'prof1'").fetchone()[0]
            conn.execute("UPDATE users SET password = ? WHERE username = 'stu1'", (db.SEED_PASSWORDS["web"]["stu1"],))
            conn.execute("UPDATE grades SET score = 91 WHERE id = 1")

        self.assertEqual(db.init_db("web"), app.secret_key)
        self.assertEqual(self.call("GET", "/").headers.get("Location"), "/login")
        self.assertEqual(self.query("SELECT score FROM grades WHERE id = 1")[0][0], 91)
        self.assertEqual(self.query("SELECT password FROM users WHERE username = 'prof1'")[0][0], professor_hash)
        self.assertEqual(self.login("stu1").status_code, 302)
        self.assertEqual(db.init_db("web"), app.secret_key)
        self.assertEqual(self.call("GET", "/grades").status_code, 200)

    def test_startup_leaves_mismatched_service_database_untouched(self):
        self.addCleanup(setattr, db, "DB_PATH", db.DB_PATH)
        db.DB_PATH = str(self.root / "wrong-service.sqlite3")
        with contextlib.closing(db.connect()) as conn, conn:
            conn.execute("CREATE TABLE infrastructure (service TEXT NOT NULL)")
            conn.execute("INSERT INTO infrastructure VALUES ('honeypot')")

        with self.assertRaises(RuntimeError):
            db.init_db("web")
        self.assertEqual(self.query("SELECT service FROM infrastructure")[0][0], "honeypot")
        tables = [row[0] for row in self.query("SELECT name FROM sqlite_master WHERE type = 'table'")]
        self.assertEqual(tables, ["infrastructure"])
        self.assertEqual(self.query("PRAGMA user_version")[0][0], 0)

    def test_student_can_read_only_own_grade(self):
        self.assertEqual(self.login("stu2").status_code, 302)
        self.assertEqual(self.call("GET", "/grades/2").status_code, 200)
        self.assertEqual(self.call("GET", "/grades/1").status_code, 404)
        denied = self.post("/grades/2", "/board/write", score="83")
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.query("SELECT score FROM grades WHERE id = 2")[0][0], 95)
        event = self.latest_event("access_denied")
        self.assertEqual((event["path"], event["role"], event["status"]), ("/grades/2", "student", 403))

    def test_professor_only_updates_assigned_grade_and_records_history(self):
        with contextlib.closing(db.connect()) as conn, conn:
            professor = conn.execute(
                "INSERT INTO users (username, password, name, role) VALUES (?, ?, ?, ?)",
                ("other_prof", "unused-fixture", "다른 과목 담당", "professor"),
            ).lastrowid
            course = conn.execute(
                "INSERT INTO courses (code, title, professor_id) VALUES (?, ?, ?)",
                ("SEC202", "다른 과목", professor),
            ).lastrowid
            student = conn.execute("SELECT id FROM users WHERE username = ?", ("stu2",)).fetchone()[0]
            other_grade = conn.execute(
                "INSERT INTO grades (student_id, course_id, score) VALUES (?, ?, ?)",
                (student, course, 71),
            ).lastrowid

        self.assertEqual(self.login("prof1").status_code, 302)
        grade_form = "/courses/1/grades"
        self.assertEqual(self.post(f"/grades/{other_grade}", grade_form, score="80").status_code, 403)
        for invalid_score in ("101", "-1", "83.5", "not-a-score"):
            with self.subTest(score=invalid_score):
                self.assertEqual(self.post("/grades/2", grade_form, score=invalid_score).status_code, 400)
        self.assertEqual(self.query("SELECT score FROM grades WHERE id = 2")[0][0], 95)
        self.assertEqual(self.post("/grades/2", grade_form, score="83").status_code, 302)
        scores = [row[0] for row in self.query("SELECT score FROM grades ORDER BY id")]
        self.assertEqual(scores, [45, 83, 71])
        latest, = self.query(
            "SELECT old_score, new_score FROM grade_history WHERE grade_id = 2 ORDER BY id DESC LIMIT 1"
        )
        self.assertEqual(tuple(latest), (95, 83))
        event = self.latest_event("grade_changed")
        self.assertEqual((event["target"], event["old_value"], event["new_value"]), ("stu2/SEC101", "95", "83"))

    def test_board_text_and_attachment_are_rendered_separately(self):
        self.assertEqual(self.login("stu2").status_code, 302)
        response = self.post(
            "/board/write",
            "/board/write",
            title="일반 게시물",
            content="비교용 & <b>서식 표기</b>",
            file=(io.BytesIO(b"ordinary file content"), "attachment-fixture.txt"),
        )
        self.assertEqual(response.status_code, 302)
        page = self.call("GET", response.headers["Location"]).get_data(as_text=True)
        self.assertIn("비교용 &amp; &lt;b&gt;서식 표기&lt;/b&gt;", page)
        self.assertNotIn("<b>서식 표기</b>", page)
        self.assertIn('href="/files/download?name=attachment-fixture.txt"', page)
        file = self.call("GET", "/files/download", query_string={"name": "attachment-fixture.txt"})
        self.assertEqual(file.status_code, 200)
        self.assertEqual(file.data, b"ordinary file content")
        file.close()

    def test_file_route_serves_registered_attachments_only(self):
        self.assertEqual(self.call("GET", "/files/download", query_string={"name": "syllabus.txt"}).status_code, 302)
        self.assertEqual(self.login("stu2").status_code, 302)
        filename = "unlisted-fixture.txt"
        (self.files / filename).write_text("unlisted file")
        file = self.call("GET", "/files/download", query_string={"name": "syllabus.txt"})
        self.assertEqual(file.status_code, 200)
        self.assertTrue(file.headers["Content-Disposition"].startswith("attachment;"))
        self.assertEqual(file.headers["X-Content-Type-Options"], "nosniff")
        file.close()
        notice = self.call("GET", "/board/1").get_data(as_text=True)
        self.assertNotIn('href="/files/download?name=syllabus.txt"', notice)
        self.assertEqual(self.call("GET", "/files/download", query_string={"name": filename}).status_code, 404)

        outside_file = self.root / "outside-fixture.txt"
        outside_file.write_text("outside storage")
        (self.files / "linked-fixture.txt").symlink_to(outside_file)
        with contextlib.closing(db.connect()) as conn, conn:
            conn.execute("INSERT INTO files (filename) VALUES (?)", ("linked-fixture.txt",))
        response = self.call("GET", "/files/download", query_string={"name": "linked-fixture.txt"})
        self.assertIn(response.status_code, (400, 404))
        self.assertNotIn(b"outside storage", response.data)

    def test_file_upload_enforces_role_format_and_visibility(self):
        filename = "registered-fixture.txt"
        self.assertEqual(self.login("stu2").status_code, 302)
        denied = self.post("/files", "/board/write", file=(io.BytesIO(b"ordinary"), filename))
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.login("prof1").status_code, 302)
        rejected = self.post("/files", "/files", file=(io.BytesIO(b"ordinary"), "unsupported-fixture.dat"))
        self.assertEqual(rejected.status_code, 400)
        rejected = self.post("/files", "/files", file=(io.BytesIO(b"ordinary"), "misnamed-fixture.pdf"))
        self.assertEqual(rejected.status_code, 400)
        self.assertFalse((self.files / "misnamed-fixture.pdf").exists())
        response = self.post(
            "/files",
            "/files",
            file=(io.BytesIO(b"ordinary"), filename),
            description="팀원의 자료",
        )
        self.assertEqual(response.status_code, 302)
        duplicate = self.post("/files", "/files", file=(io.BytesIO(b"replacement"), filename))
        self.assertEqual(duplicate.status_code, 409)
        listed, = self.query("SELECT description FROM files WHERE filename = ?", (filename,))
        self.assertEqual(listed[0], "팀원의 자료")
        self.assertEqual((self.files / filename).read_bytes(), b"ordinary")

    def test_write_requires_csrf_token(self):
        self.assertEqual(
            self.call(
                "POST", "/login", data={"username": "stu2", "password": db.SEED_PASSWORDS["web"]["stu2"]}
            ).status_code,
            403,
        )
        self.assertEqual(self.login("stu2").status_code, 302)
        before = self.query("SELECT COUNT(*) FROM posts")[0][0]
        denied = self.call("POST", "/board/write", data={"title": "확인용", "content": "본문"})
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.query("SELECT COUNT(*) FROM posts")[0][0], before)

    def test_demo_reset_requires_flag_and_csrf(self):
        with patch.dict(os.environ, DEMO_RESET_ENABLED="1"):
            confirm = self.call("GET", "/db/reset")
            self.assertEqual(confirm.status_code, 200)
            parser = FormTokenParser()
            parser.feed(confirm.get_data(as_text=True))
            with contextlib.closing(db.connect()) as conn, conn:
                conn.execute("UPDATE grades SET score = 100")
            self.assertEqual(self.call("POST", "/db/reset", data={"csrf_token": parser.token}).status_code, 200)
            scores = self.query("SELECT username, score FROM grades JOIN users ON student_id = users.id")
            self.assertEqual(dict(scores), {"stu1": 45, "stu2": 95})
            self.assertEqual({row[0] for row in self.query("SELECT role FROM users")}, {"student", "professor"})

        self.assertEqual(self.login("prof1").status_code, 302)
        self.assertEqual(self.call("GET", "/db/reset").status_code, 404)


class WafRedactionTest(unittest.TestCase):
    def test_sensitive_matches_only_log_the_field_name(self):
        benign_text = "javascript: classroom vocabulary"
        form = "application/x-www-form-urlencoded"
        multipart = "multipart/form-data; boundary=demo"
        part = f'--demo\r\nContent-Disposition: form-data; name="note"\r\n\r\n{benign_text}\r\n--demo--\r\n'
        cases = (
            (form, urlencode({"password": benign_text}), "password"),
            (form, urlencode({"csrf_token": benign_text}), "csrf_token"),
            (multipart, part, "multipart"),
        )
        for content_type, body, field in cases:
            with self.subTest(field=field):
                match = waf.inspect(
                    {"REQUEST_METHOD": "POST", "PATH_INFO": "/login", "CONTENT_TYPE": content_type},
                    body.encode(),
                )
                self.assertIsNotNone(match)
                self.assertEqual(match.summary, f"{field} 필드")


if __name__ == "__main__":
    unittest.main(verbosity=2)
