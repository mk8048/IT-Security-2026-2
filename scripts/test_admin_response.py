"""패치 앱의 관리자 대응 흐름을 임시 DB에서 검사한다."""
import re
import os
import tempfile
import unittest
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


class AdminResponseTest(unittest.TestCase):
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

    def login(self, ip):
        token = self.token("/login")
        return self.call("POST", "/login", {"username": "admin", "password": "admin-pass", "csrf_token": token}, ip)

    def login_as_professor(self, ip):
        token = self.token("/login")
        return self.call("POST", "/login", {"username": "prof1", "password": "prof-pass", "csrf_token": token}, ip)

    def test_professor_can_use_management_console(self):
        self.assertEqual(self.login_as_professor("198.51.100.22").status_code, 302)
        for path in ("/admin/security", "/admin/events", "/admin/grade-corrections"):
            with self.subTest(path=path):
                self.assertEqual(self.call("GET", path).status_code, 200)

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
        other.post("/login", data={"username": "admin", "password": "admin-pass", "csrf_token": token},
                   environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32})
        page = other.get("/admin/security", environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32})
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertEqual(other.post("/admin/ip-blocks/198.51.100.20/release", data={"csrf_token": token},
                                    environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32}).status_code, 302)

        with db.connect() as conn:
            conn.execute("UPDATE grades SET score = 95 WHERE id = 2")
        page = other.get("/admin/security", environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32})
        self.assertIn("성적 변경 이력", page.get_data(as_text=True))
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertEqual(other.post("/admin/grades/2/restore", data={"csrf_token": token},
                                    environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers={"X-Forwarded-For": "198.51.100.21", "X-Request-ID": "b" * 32}).status_code, 302)
        with db.connect() as conn:
            self.assertEqual(conn.execute("SELECT score FROM grades WHERE id = 2").fetchone()[0], 72)

    def test_grade_correction_requires_admin_approval(self):
        student = app.test_client()
        headers = {"X-Forwarded-For": "198.51.100.30", "X-Request-ID": "c" * 32}
        page = student.get("/login", environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers=headers)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertEqual(student.post("/login", data={"username": "stu1", "password": "stu1-pass", "csrf_token": token},
                                    environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers=headers).status_code, 302)
        page = student.get("/grades/1", environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers=headers)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertEqual(student.post("/grade-corrections", data={"grade_id": "1", "requested_score": "90", "reason": "재검토", "csrf_token": token},
                                    environ_base={"REMOTE_ADDR": os.environ["TRUSTED_GATEWAY"]}, headers=headers).status_code, 302)
        with db.connect() as conn:
            self.assertEqual(conn.execute("SELECT score FROM grades WHERE id = 1").fetchone()[0], 85)
            request_id = conn.execute("SELECT id FROM grade_correction_requests ORDER BY id DESC LIMIT 1").fetchone()[0]
        self.login("198.51.100.20")
        page = self.call("GET", "/admin/grade-corrections")
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertEqual(self.call("POST", f"/admin/grade-corrections/{request_id}/approve", {"csrf_token": token}).status_code, 302)
        with db.connect() as conn:
            self.assertEqual(conn.execute("SELECT score FROM grades WHERE id = 1").fetchone()[0], 90)


if __name__ == "__main__":
    unittest.main(verbosity=2)
