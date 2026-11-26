"""Run inside gateway: docker compose exec -T gateway python < scripts/test_events.py.

gateway 보안 이벤트 저장소(services/events.py)의 형식·집계·전환 정책·동시성을 검사한다.
실제 /data/events.sqlite3를 건드리지 않도록 /tmp(tmpfs)의 임시 DB를 쓴다.
"""
import contextlib
import io
import json
import multiprocessing
import os
import sqlite3
import tempfile
import unittest

from services import events

ENV = {"HTTP_X_FORWARDED_FOR": "203.0.113.7", "HTTP_X_REQUEST_ID": "a" * 32,
       "REQUEST_METHOD": "POST", "PATH_INFO": "/login",
       # 민감 헤더: 어떤 이벤트에도 남으면 안 된다
       "HTTP_COOKIE": "session_token=secret-cookie", "HTTP_AUTHORIZATION": "Bearer secret-token"}
T0 = 1_000_000.0


def _worker(path, n, queue):
    # 다른 프로세스(워커)에서 같은 키로 탐지를 기록하고 돌려받은 횟수를 모은다
    events.DB_PATH = path
    queue.put([events.record_attack(ENV, rule_id="SQLI-LOGIN-001", attack_type="sql_injection",
                                    account="prof1'--", summary="prof1'--")[0] for _ in range(n)])


class EventStoreTest(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(dir="/tmp", suffix=".sqlite3")
        os.close(fd)
        events.DB_PATH = self.path
        events.init()

    def tearDown(self):
        for suffix in ("", "-wal", "-shm"):
            with contextlib.suppress(FileNotFoundError):
                os.remove(self.path + suffix)

    def attack(self, now, ip="203.0.113.7", account="prof1'--", rule="SQLI-LOGIN-001"):
        env = dict(ENV, HTTP_X_FORWARDED_FOR=ip)
        with contextlib.redirect_stdout(io.StringIO()):
            return events.record_attack(env, rule_id=rule, attack_type="sql_injection",
                                        account=account, summary=account, now=now)

    def test_normalize_account(self):
        self.assertEqual(events.normalize_account("prof1'--"), "prof1")
        self.assertEqual(events.normalize_account("prof1' OR '1'='1"), "prof1")
        self.assertEqual(events.normalize_account("admin"), "admin")
        self.assertIsNone(events.normalize_account("' OR 1=1--"))
        self.assertIsNone(events.normalize_account(None))

    def test_summary_is_limited_and_control_free(self):
        value = events.summarize("a\r\nb\x00" + "x" * 500)
        self.assertEqual(len(value), events.SUMMARY_LIMIT)
        self.assertNotRegex(value, r"[\x00-\x1f]")

    def test_policy_blocks_twice_then_diverts(self):
        # 시나리오 ⑦: 1·2회차 차단, 3회차 허니팟 전환
        self.assertEqual(self.attack(T0), (1, "blocked"))
        self.assertEqual(self.attack(T0 + 60), (2, "blocked"))
        self.assertFalse(events.is_diverted("203.0.113.7", now=T0 + 61))
        self.assertEqual(self.attack(T0 + 120), (3, "diverted"))
        self.assertTrue(events.is_diverted("203.0.113.7", now=T0 + 121))
        # 전환 유지 시간(30분)이 지나면 해제된다
        self.assertFalse(events.is_diverted("203.0.113.7", now=T0 + 120 + events.DIVERT_SECONDS + 1))

    def test_window_and_keys_are_separate(self):
        self.attack(T0)
        self.attack(T0 + 1)
        # 5분이 지나면 이전 탐지는 세지 않는다
        self.assertEqual(self.attack(T0 + events.WINDOW_SECONDS + 2), (1, "blocked"))
        # IP·계정·규칙이 하나라도 다르면 따로 센다
        self.assertEqual(self.attack(T0 + 400, ip="198.51.100.9"), (1, "blocked"))
        self.assertEqual(self.attack(T0 + 400, account="stu1'--"), (1, "blocked"))
        self.assertEqual(self.attack(T0 + 400, rule="SQLI-OTHER"), (1, "blocked"))

    def test_log_line_and_db_row_format(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            events.record_attack(ENV, rule_id="SQLI-LOGIN-001", attack_type="sql_injection",
                                 account="prof1'--", summary="prof1'--", now=T0)
        line = json.loads(out.getvalue().splitlines()[0])
        for key in ("timestamp", "request_id", "service", "event_type", "source_ip",
                    "method", "path", "account", "rule_id", "attack_type", "action", "summary"):
            self.assertIn(key, line)
        self.assertEqual((line["service"], line["event_type"], line["account"], line["action"]),
                         ("gateway", "attack_detected", "prof1", "blocked"))
        self.assertNotIn("ts", line)
        stored = "".join(str(v) for row in sqlite3.connect(self.path).execute("SELECT * FROM events")
                         for v in row)
        for secret in ("secret-cookie", "secret-token"):
            self.assertNotIn(secret, out.getvalue())
            self.assertNotIn(secret, stored)

    def test_concurrent_workers_count_exactly(self):
        # Gunicorn 워커 2개를 흉내 낸 두 프로세스가 동시에 기록해도 횟수가 겹치거나 빠지지 않아야 한다
        queue = multiprocessing.Queue()
        procs = [multiprocessing.Process(target=_worker, args=(self.path, 15, queue)) for _ in range(2)]
        with contextlib.redirect_stdout(io.StringIO()):
            for p in procs:
                p.start()
            counts = queue.get(timeout=30) + queue.get(timeout=30)
            for p in procs:
                p.join(timeout=30)
        self.assertEqual(sorted(counts), list(range(1, 31)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
