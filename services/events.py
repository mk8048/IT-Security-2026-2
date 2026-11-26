"""보안 이벤트 저장소.

각 서비스가 자기 볼륨의 /data/events.sqlite3에 보안 이벤트를 저장하고,
같은 내용을 기존 요청 로그(audit.http_request)와 같은 형식의 한 줄 JSON으로 stdout에도 남긴다.

- gateway: WAF 탐지·차단·허니팟 전환. record_attack()이 횟수 집계와 전환 상태까지 처리한다.
- web·honeypot: 로그인·권한 거부·성적 변경·파일 다운로드·글 작성·허니팟 행위. audit.emit() → record().
- 서비스끼리 이벤트를 보내지 않는다. 앱→gateway 경로는 격리상 막혀 있어야 한다.
  여러 서비스의 이벤트를 모아 보는 방법은 관리자 화면(8단계)에서 gateway→앱 방향으로 설계한다.
- 앱 DB(app.sqlite3)와 다른 파일이라 시연용 DB 초기화(reset_db)를 해도 이벤트는 남는다.
- 비밀번호·쿠키·토큰은 저장할 수 있는 필드 자체가 없다. 문자열 값은 길이를 제한한다.
필드 정의는 docs/event-schema.md를 따른다.
"""
import json
import re
import sqlite3
import time
from datetime import datetime, timezone

DB_PATH = "/data/events.sqlite3"

# 시나리오 ⑦ 정책: 5분 안에 같은 IP·계정·탐지 규칙이 반복되면 3회차부터 허니팟으로 전환한다.
WINDOW_SECONDS = 5 * 60
DIVERT_THRESHOLD = 3
DIVERT_SECONDS = 30 * 60
SUMMARY_LIMIT = 100

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,              -- UNIX 초 (시간창 집계용)
    timestamp   TEXT NOT NULL,              -- ISO 8601 UTC (사람이 읽는 값)
    request_id  TEXT NOT NULL DEFAULT '',
    service     TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    source_ip   TEXT NOT NULL DEFAULT '',
    method      TEXT NOT NULL DEFAULT '',
    path        TEXT NOT NULL DEFAULT '',
    account     TEXT,
    rule_id     TEXT,
    attack_type TEXT,
    action      TEXT,
    summary     TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_window ON events(source_ip, account, rule_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);

-- IP 단위 허니팟 전환 상태. 전환된 IP의 이후 요청도 허니팟으로 보내기 위해 유지한다.
CREATE TABLE IF NOT EXISTS diversions (
    source_ip   TEXT PRIMARY KEY,
    account     TEXT,
    rule_id     TEXT,
    started_at  REAL NOT NULL,
    expires_at  REAL NOT NULL
);
"""

# 앱 이벤트용 컬럼. SCHEMA 이후에 추가되어, 이미 만들어진 DB에는 init()이 없는 컬럼만 추가한다(ALTER TABLE).
ADDED_COLUMNS = {
    "status": "INTEGER",       # HTTP 응답 코드
    "result": "TEXT",          # 처리 결과 (success, error, not_found 등)
    "auth_result": "TEXT",     # 로그인 결과 (success, fail, error)
    "user_id": "INTEGER",      # 서버가 확인한 사용자 ID
    "role": "TEXT",            # 서버가 확인한 역할
    "target": "TEXT",          # 대상 (예: 성적 stu2/SEC101, 게시글 post:3)
    "old_value": "TEXT",       # 변경 전 값
    "new_value": "TEXT",       # 변경 후 값
    "actor": "TEXT",           # 수행 계정 (사고 대응 등)
    "reason": "TEXT",          # 사유 (사고 대응 등)
}

# record()에 넘길 수 있는 필드. 여기에 없는 키(password 등)는 오류로 거부한다.
EXTRA_FIELDS = {"account", "rule_id", "attack_type", "action", "summary", *ADDED_COLUMNS}

_ACCOUNT_RE = re.compile(r"[A-Za-z0-9_]{1,20}")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def connect():
    # 여러 워커가 동시에 쓰므로 잠금 대기 시간을 두고, 트랜잭션은 직접 연다(isolation_level=None).
    conn = sqlite3.connect(DB_PATH, timeout=5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


def init():
    """테이블을 만들고 빠진 컬럼을 추가한다. 서비스 시작 시마다 호출해도 안전하다."""
    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(events)")}
        for name, kind in ADDED_COLUMNS.items():
            if name not in existing:
                try:
                    conn.execute(f"ALTER TABLE events ADD COLUMN {name} {kind}")
                except sqlite3.OperationalError as e:
                    # 다른 워커가 먼저 추가한 경우만 무시한다
                    if "duplicate column" not in str(e):
                        raise
    finally:
        conn.close()


def normalize_account(value):
    """공격 문자열이 섞인 아이디에서 앞쪽의 정상 아이디 문자만 남긴다.

    예: "prof1'--" -> "prof1". 같은 교수 ID를 노린 반복 시도를 하나로 묶기 위한 값이다.
    아이디 문자로 시작하지 않으면 None을 돌려준다.
    """
    match = _ACCOUNT_RE.match(value or "")
    return match.group(0) if match else None


def summarize(value):
    """의심 입력 요약: 제어 문자를 없애고 길이를 제한한다 (화면 출력 인코딩은 조회 화면에서 한다)."""
    if value is None:
        return None
    return _CONTROL_RE.sub(" ", str(value))[:SUMMARY_LIMIT]


def _base(environ, event_type, now, service="gateway", source_ip=None):
    # gateway: 출발지 IP는 nginx가 $remote_addr로 덮어쓴 X-Forwarded-For (gateway는 nginx 요청만 받는다).
    # 앱: 호출부가 신뢰 gateway를 확인한 auth.client_ip() 값을 source_ip로 넘긴다.
    if source_ip is None:
        source_ip = environ.get("HTTP_X_FORWARDED_FOR", environ.get("REMOTE_ADDR", ""))
    return {
        "ts": now,
        "timestamp": datetime.fromtimestamp(now, timezone.utc).isoformat(),
        "request_id": environ.get("HTTP_X_REQUEST_ID", ""),
        "service": service,
        "event_type": event_type,
        "source_ip": source_ip,
        "method": environ.get("REQUEST_METHOD", ""),
        "path": environ.get("PATH_INFO", "")[:200],
    }


def _insert(conn, event):
    columns = ", ".join(event)
    marks = ", ".join("?" for _ in event)
    conn.execute(f"INSERT INTO events ({columns}) VALUES ({marks})", list(event.values()))


def _print(event):
    # 기존 audit()와 같은 한 줄 JSON 형식으로 Docker 로그에도 남긴다 (ts는 DB 집계용이라 제외).
    print(json.dumps({k: v for k, v in event.items() if k != "ts"}, ensure_ascii=False), flush=True)


def record(event_type, *, environ, service, source_ip=None, now=None, **fields):
    """보안 이벤트 1건을 저장하고 stdout에 남긴다 (앱 이벤트용).

    fields는 EXTRA_FIELDS에 있는 키만 받는다. account는 정규화하고 문자열은 SUMMARY_LIMIT로 자른다.
    DB 저장에 실패해도 요청 처리를 막지 않도록 store_error를 표시해 stdout에는 남긴다.
    """
    unknown = set(fields) - EXTRA_FIELDS
    if unknown:
        raise ValueError(f"기록할 수 없는 이벤트 필드: {sorted(unknown)}")
    now = time.time() if now is None else now
    event = _base(environ, event_type, now, service, source_ip)
    for key, value in fields.items():
        if value is None:
            continue
        if key == "account":
            value = normalize_account(value)
        elif isinstance(value, str):
            value = summarize(value)
        event[key] = value
    try:
        conn = connect()
        try:
            _insert(conn, event)
        finally:
            conn.close()
    except sqlite3.Error:
        event["store_error"] = True
    _print(event)
    return event


def record_attack(environ, *, rule_id, attack_type, account=None, summary=None, now=None,
                  divertible=True):
    """WAF 차단 모드의 탐지 1건을 기록하고 정책에 따른 조치를 돌려준다 (gateway 전용).

    같은 source_ip·account·rule_id의 WINDOW_SECONDS 안 탐지 횟수(이번 건 포함)를 센다.
    횟수에는 실제로 조치한 탐지(blocked·diverted)만 넣는다. monitor 모드 기록은 세지 않는다.
    전환 대상 규칙(divertible)이면 DIVERT_THRESHOLD 미만은 "blocked", 이상은 "diverted"이며,
    전환 시 diversions에 IP를 등록하고 honeypot_diverted 이벤트도 남긴다.
    일반 규칙(divertible=False)은 횟수와 관계없이 항상 "blocked"이다.
    기록과 집계는 한 트랜잭션이라 워커 간 경쟁에도 횟수가 어긋나지 않는다.
    반환값: (횟수, 조치)
    """
    now = time.time() if now is None else now
    event = _base(environ, "attack_detected", now)
    event.update(account=normalize_account(account), rule_id=rule_id,
                 attack_type=attack_type, summary=summarize(summary))
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        count = conn.execute(
            "SELECT COUNT(*) FROM events WHERE event_type = 'attack_detected' AND source_ip = ? "
            "AND account IS ? AND rule_id = ? AND ts > ? AND action IN ('blocked', 'diverted')",
            (event["source_ip"], event["account"], rule_id, now - WINDOW_SECONDS),
        ).fetchone()[0] + 1
        event["action"] = "diverted" if divertible and count >= DIVERT_THRESHOLD else "blocked"
        _insert(conn, event)
        diverted = None
        if event["action"] == "diverted":
            conn.execute(
                "INSERT INTO diversions (source_ip, account, rule_id, started_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(source_ip) DO UPDATE SET "
                "account = excluded.account, rule_id = excluded.rule_id, "
                "started_at = excluded.started_at, expires_at = excluded.expires_at",
                (event["source_ip"], event["account"], rule_id, now, now + DIVERT_SECONDS),
            )
            diverted = _base(environ, "honeypot_diverted", now)
            diverted.update(account=event["account"], rule_id=rule_id, action="diverted")
            _insert(conn, diverted)
        conn.execute("COMMIT")
    except BaseException:
        # BEGIN 자체가 실패한 경우(잠금 시간 초과 등)에는 되돌릴 트랜잭션이 없다
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    _print(event)
    if diverted:
        _print(diverted)
    return count, event["action"]


def is_diverted(source_ip, now=None):
    """이 IP가 아직 허니팟 전환 상태인지 확인한다 (만료 시각 이전이면 True)."""
    now = time.time() if now is None else now
    conn = connect()
    try:
        row = conn.execute("SELECT 1 FROM diversions WHERE source_ip = ? AND expires_at > ?",
                           (source_ip, now)).fetchone()
    finally:
        conn.close()
    return row is not None
