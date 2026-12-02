"""패치 앱의 교수 계정으로 보안 대응과 성적 정정 흐름을 검사한다."""
import re
import os
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

import db
import events

ROOT = Path(tempfile.mkdtemp(prefix="security-lab-admin-"))
(ROOT / "files").mkdir()
db.DB_PATH = str(ROOT / "app.sqlite3")
db.FILES_DIR = str(ROOT / "files")
events.DB_PATH = str(ROOT / "events.sqlite3")

from app import app  # noqa: E402

app.config["TESTING"] = True
app.secret_key = db.init_db("web")
events.init()


class ProfessorResponseTest(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def call(self, method, path, data=None, ip="198.51.100.20"):
        return self.client.open(
            path,
            method=method,
            data=data,
            environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]},
            headers={"X-Forwarded-For": ip, "X-Request-ID": "a" * 32},
        )

    def token(self, path):
        response = self.call("GET", path)
        match = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))
        self.assertIsNotNone(match)
        return match[1]

    def login(self, ip, username="prof1"):
        token = self.token("/login")
        return self.call("POST", "/login", {"username": username, "password": db.SEED_PASSWORDS["web"][username],
                                            "csrf_token": token}, ip)

    def test_professor_can_use_management_console(self):
        self.assertEqual(self.login("198.51.100.22").status_code, 302)
        home = self.call("GET", "/").get_data(as_text=True)
        for path in ("/admin/security", "/admin/events"):
            with self.subTest(path=path):
                self.assertIn(f'href="{path}"', home)
                self.assertEqual(self.call("GET", path).status_code, 200)
        with closing(db.connect()) as conn:
            session_id = conn.execute("SELECT MAX(id) FROM sessions").fetchone()[0]
        token = self.token("/admin/security")
        self.assertEqual(self.call("POST", f"/admin/sessions/{session_id}/revoke", {"csrf_token": token}).status_code, 302)
        self.assertEqual(self.call("GET", "/").headers.get("Location"), "/login")

    def test_student_cannot_open_management_console(self):
        self.assertEqual(self.login("198.51.100.22", "stu1").status_code, 302)
        home = self.call("GET", "/").get_data(as_text=True)
        for path in ("/admin/security", "/admin/events"):
            with self.subTest(path=path):
                self.assertNotIn(f'href="{path}"', home)
                self.assertEqual(self.call("GET", path).status_code, 403)

    def test_console_restore_and_ip_lifecycle(self):
        self.login("198.51.100.20")
        self.assertEqual(self.call("GET", "/admin/security").status_code, 200)
        self.assertEqual(self.call("GET", "/admin/events").status_code, 200)

        token = self.token("/admin/security")
        self.assertEqual(self.call("POST", "/admin/ip-blocks", {
            "ip": "198.51.100.20", "reason": "test", "csrf_token": token,
        }).status_code, 302)
        self.assertEqual(self.call("GET", "/").status_code, 403)

        other = app.test_client()
        login_page = other.open("/login", method="GET", environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]},
                                headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32})
        token = re.search(r'name="csrf_token" value="([^"]+)"', login_page.get_data(as_text=True))[1]
        other.post("/login", data={"username": "prof1", "password": db.SEED_PASSWORDS["web"]["prof1"], "csrf_token": token},
                   environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32})
        page = other.get("/admin/security", environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32})
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertEqual(other.post("/admin/ip-blocks/198.51.100.20/release", data={"csrf_token": token},
                                    environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32}).status_code, 302)

        with closing(db.connect()) as conn, conn:
            conn.execute("UPDATE grades SET score = 95 WHERE id = 2")
        page = other.get("/admin/security", environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32})
        self.assertNotIn("성적 변경 이력", page.get_data(as_text=True))
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertEqual(other.post("/admin/grades/2/restore", data={"csrf_token": token},
                                    environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32}).status_code, 302)
        with closing(db.connect()) as conn:
            self.assertEqual(conn.execute("SELECT score FROM grades WHERE id = 2").fetchone()[0], 95)

    def test_grade_correction_requires_professor_approval(self):
        self.assertEqual(self.login("198.51.100.20").status_code, 302)
        self.assertEqual(self.call("GET", "/admin/grade-corrections").status_code, 404)
        self.assertEqual(self.call("POST", "/grade-corrections", data={}).status_code, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
