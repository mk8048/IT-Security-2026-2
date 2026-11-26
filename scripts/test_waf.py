"""Run inside gateway: docker compose exec -T gateway python < scripts/test_waf.py.

미니 WAF의 규칙 탐지·오탐 여부와 gateway 분기(차단·허니팟 전환·모드)를 검사한다.
web·honeypot 대신 컨테이너 안의 가짜 백엔드 두 개로 어느 쪽에 전달됐는지 확인하고,
실제 /data/events.sqlite3가 아니라 /tmp의 임시 DB를 쓴다.
"""
import contextlib
import io
import os
import sqlite3
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlencode

import events
import gateway
import waf

REAL_CONNECTION = gateway.http.client.HTTPConnection
HITS = []
SECRET = "pw-marker-5d1c"   # 비밀번호 필드에 넣는 값: 로그·이벤트 어디에도 나오면 안 된다


class Backend(BaseHTTPRequestHandler):
    def _reply(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        HITS.append(self.server.name)
        data = self.server.name.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _reply

    def log_message(self, *args):
        pass


def environ(method, path, form=None, query="", ip="100.64.0.10", body=None, ctype=None):
    if body is None:
        body = urlencode(form).encode() if form else b""
        ctype = "application/x-www-form-urlencoded" if form else ""
    return {"REMOTE_ADDR": gateway.NGINX, "PATH_INFO": path, "RAW_URI": path + ("?" + query if query else ""),
            "QUERY_STRING": query, "REQUEST_METHOD": method, "CONTENT_LENGTH": str(len(body)),
            "CONTENT_TYPE": ctype or "", "HTTP_X_REQUEST_ID": "c" * 32, "HTTP_X_FORWARDED_FOR": ip,
            "wsgi.input": io.BytesIO(body)}


def multipart(filename, content):
    body = ("--B\r\nContent-Disposition: form-data; name=\"description\"\r\n\r\nx\r\n"
            f"--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
            f"Content-Type: text/html\r\n\r\n{content}\r\n--B--\r\n").encode()
    return {"body": body, "ctype": "multipart/form-data; boundary=B"}


# (요청, 기대 규칙). 공격 요청 집합
ATTACKS = [
    (("POST", "/login", {"username": "prof1'--", "password": "x"}), "SQLI-LOGIN-001"),
    (("POST", "/login", {"username": "admin' or '1'='1", "password": "x"}), "SQLI-LOGIN-001"),
    (("POST", "/login", {"username": "prof1", "password": "' OR '1'='1"}), "SQLI-LOGIN-001"),
    (("POST", "/grades/2", {"score": "100 WHERE 1=1 --"}), "SQLI-002"),
    (("GET", "/board", None, urlencode({"q": "1 union select password from users"})), "SQLI-002"),
    (("POST", "/board/write", {"title": "이의 신청", "content": "<script>alert(1)</script>"}), "XSS-001"),
    (("POST", "/board/write", {"title": "t", "content": "<img src=x onerror=alert(1)>"}), "XSS-001"),
    (("GET", "/files/download", None, urlencode({"name": "../../app/auth.py"})), "PATH-001"),
    (("GET", "/files/download", None, "name=%252e%252e%252fetc%252fpasswd"), "PATH-001"),   # 이중 인코딩
]
MULTIPART_ATTACKS = [
    (multipart("../data/x.txt", "hello"), "PATH-001"),
    (multipart("xss.html", "<script>alert(1)</script>"), "XSS-001"),
]
# 정상 요청 집합: 하나라도 탐지되면 오탐이다
NORMAL = [
    ("POST", "/login", {"username": "prof1", "password": "prof-pass"}),
    ("POST", "/login", {"username": "stu2", "password": "p@ss'word"}),
    ("POST", "/grades/2", {"score": "85"}),
    ("POST", "/board/write", {"title": "중간고사 일정", "content": "교수님, 성적 이의 신청합니다. It's my mistake."}),
    ("POST", "/board/write", {"title": "질문", "content": "1 + 1 = 2 인가요? 'A' or 'B' 중 무엇인가요"}),
    ("GET", "/files/download", None, urlencode({"name": "syllabus.txt"})),
    ("GET", "/board", None, "page=2"),
]


def env_of(case):
    method, path, form, *rest = case
    return environ(method, path, form, query=rest[0] if rest else "")


class WafRuleTest(unittest.TestCase):
    def test_attacks_are_detected(self):
        for case, rule in ATTACKS:
            env = env_of(case)
            match = waf.inspect(env, env["wsgi.input"].getvalue())
            self.assertIsNotNone(match, case)
            self.assertEqual(match.rule_id, rule, case)
        for kwargs, rule in MULTIPART_ATTACKS:
            env = environ("POST", "/files", **kwargs)
            self.assertEqual(waf.inspect(env, kwargs["body"]).rule_id, rule)

    def test_normal_requests_are_not_detected(self):
        for case in NORMAL:
            env = env_of(case)
            self.assertIsNone(waf.inspect(env, env["wsgi.input"].getvalue()), case)

    def test_login_match_details(self):
        env = env_of(("POST", "/login", {"username": "prof1'--", "password": "x"}))
        match = waf.inspect(env, env["wsgi.input"].getvalue())
        self.assertEqual((match.account, match.divertible, match.summary), ("prof1'--", True, "prof1'--"))
        env = env_of(("POST", "/login", {"username": "prof1", "password": SECRET + "' or '1'='1"}))
        match = waf.inspect(env, env["wsgi.input"].getvalue())
        self.assertEqual(match.summary, "password 필드")


class GatewayFlowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.servers, cls.threads, cls.ports = [], [], {}
        for name in ("web", "honeypot"):
            server = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
            server.name = name
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            cls.servers.append(server)
            cls.threads.append(thread)
            cls.ports[name] = server.server_port
        cls.patcher = patch.object(gateway.http.client, "HTTPConnection",
                                   side_effect=lambda host, port, timeout=5:
                                   REAL_CONNECTION("127.0.0.1", cls.ports[host], timeout=2))
        cls.patcher.start()

    @classmethod
    def tearDownClass(cls):
        cls.patcher.stop()
        for server, thread in zip(cls.servers, cls.threads):
            server.shutdown()
            server.server_close()
            thread.join()

    def setUp(self):
        fd, self.db = tempfile.mkstemp(dir="/tmp", suffix=".sqlite3")
        os.close(fd)
        events.DB_PATH = self.db
        events.init()
        gateway.TARGET, gateway.WAF_MODE = "web", "block"
        self.out = io.StringIO()

    def tearDown(self):
        for suffix in ("", "-wal", "-shm"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(self.db + suffix)

    def call(self, env):
        status = []
        HITS.clear()
        with contextlib.redirect_stdout(self.out):
            data = b"".join(gateway.app(env, lambda s, h: status.append(s)))
        return int(status[0].split()[0]), (HITS[0] if HITS else None), data

    def sqli_login(self, ip="100.64.0.10", password="x"):
        return self.call(environ("POST", "/login", {"username": "prof1'--", "password": password}, ip=ip))

    def actions(self):
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            return [tuple(r) for r in conn.execute("SELECT event_type, action, rule_id FROM events ORDER BY id")]

    def test_block_mode_diverts_third_login_sqli(self):
        # 시나리오 ⑦·⑧: 1·2회차 차단, 3회차 허니팟, 이후 같은 IP의 정상 요청도 허니팟
        self.assertEqual(self.sqli_login()[:2], (403, None))
        self.assertEqual(self.sqli_login()[:2], (403, None))
        self.assertEqual(self.sqli_login()[:2], (200, "honeypot"))
        self.assertEqual(self.call(environ("GET", "/courses/1/grades"))[:2], (200, "honeypot"))
        self.assertEqual(self.call(environ("GET", "/courses/1/grades", ip="100.64.0.99"))[:2], (200, "web"))
        self.assertEqual(self.actions(), [("attack_detected", "blocked", "SQLI-LOGIN-001"),
                                          ("attack_detected", "blocked", "SQLI-LOGIN-001"),
                                          ("attack_detected", "diverted", "SQLI-LOGIN-001"),
                                          ("honeypot_diverted", "diverted", "SQLI-LOGIN-001")])
        # 이미 전환된 IP의 공격은 허니팟으로 보내고 in_honeypot으로만 기록한다
        self.assertEqual(self.sqli_login()[:2], (200, "honeypot"))
        self.assertEqual(self.actions()[-1][1], "in_honeypot")

    def test_block_page(self):
        status, backend, data = self.sqli_login()
        self.assertEqual((status, backend), (403, None))
        self.assertIn(b"c" * 32, data)
        self.assertNotIn(b"SQLI", data)       # 규칙 내용은 노출하지 않는다

    def test_general_attacks_are_blocked_but_never_diverted(self):
        xss = {"title": "t", "content": "<script>alert(1)</script>"}
        for _ in range(4):
            self.assertEqual(self.call(environ("POST", "/board/write", xss))[:2], (403, None))
        self.assertEqual(self.call(environ("GET", "/board"))[:2], (200, "web"))
        self.assertNotIn("honeypot_diverted", [a[0] for a in self.actions()])

    def test_normal_requests_pass_in_block_mode(self):
        for case in NORMAL:
            self.assertEqual(self.call(env_of(case))[:2], (200, "web"), case)
        self.assertEqual(self.actions(), [])

    def test_monitor_mode_records_without_blocking_or_counting(self):
        gateway.WAF_MODE = "monitor"
        for _ in range(3):
            self.assertEqual(self.sqli_login()[:2], (200, "web"))
        self.assertEqual([a[1] for a in self.actions()], ["monitored"] * 3)
        # monitor 기록은 횟수에 들어가지 않으므로 차단 모드로 바꾼 첫 공격은 1회차(차단)이다
        gateway.WAF_MODE = "block"
        self.assertEqual(self.sqli_login()[:2], (403, None))

    def test_off_mode_skips_inspection(self):
        gateway.WAF_MODE = "off"
        self.assertEqual(self.sqli_login()[:2], (200, "web"))
        self.assertEqual(self.actions(), [])

    def test_forced_honeypot_target_skips_waf(self):
        gateway.TARGET = "honeypot"     # check_routes.sh의 전체 허니팟 고정
        self.assertEqual(self.sqli_login()[:2], (200, "honeypot"))
        self.assertEqual(self.call(environ("GET", "/login"))[:2], (200, "honeypot"))
        self.assertEqual(self.actions(), [])

    def test_password_value_is_never_logged(self):
        self.sqli_login(password=SECRET + "' or '1'='1")
        self.call(environ("POST", "/login", {"username": "prof1", "password": SECRET + "' or '1'='1"}))
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            stored = " ".join(str(v) for row in conn.execute("SELECT * FROM events") for v in row)
        self.assertNotIn(SECRET, self.out.getvalue())
        self.assertNotIn(SECRET, stored)
        self.assertIn("password 필드", stored)


if __name__ == "__main__":
    unittest.main(verbosity=2)
