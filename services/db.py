"""web 서비스와 honeypot 서비스가 공유하는 SQLite 스키마 및 초기화 모듈.

이 모듈에는 스키마, 연결 헬퍼, 초기 데이터만 둔다.
의도적으로 취약한 쿼리(또는 매개변수화된 수정 쿼리)는 이 모듈이 아니라
각 기능 코드에 작성한다.
"""
import re
import secrets
import sqlite3
from contextlib import closing
from urllib.parse import quote, unquote

from werkzeug.security import generate_password_hash

DB_PATH = "/data/app.sqlite3"
FILES_DIR = "/files"

SCHEMA = """
CREATE TABLE IF NOT EXISTS infrastructure (
    service TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password      TEXT NOT NULL,
    name          TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('student', 'professor')),
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS courses (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    code          TEXT NOT NULL UNIQUE,
    title         TEXT NOT NULL,
    professor_id  INTEGER NOT NULL REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS grades (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    student_id    INTEGER NOT NULL REFERENCES users(id),
    course_id     INTEGER NOT NULL REFERENCES courses(id),
    score         INTEGER NOT NULL CHECK (score BETWEEN 0 AND 100),
    updated_at    TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (student_id, course_id)
);

-- 변조된 성적을 복구할 수 있도록 모든 성적 변경을 기록한다.
CREATE TABLE IF NOT EXISTS grade_history (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    grade_id      INTEGER NOT NULL REFERENCES grades(id),
    changed_by    INTEGER REFERENCES users(id),   -- 변경 주체를 알 수 없으면 NULL
    old_score     INTEGER,
    new_score     INTEGER NOT NULL,
    source_ip     TEXT,
    changed_at    TEXT NOT NULL DEFAULT (datetime('now')),
    restored_at   TEXT                            -- 복구(롤백)된 시각
);
CREATE INDEX IF NOT EXISTS idx_grade_history_grade ON grade_history(grade_id);

CREATE TABLE IF NOT EXISTS grade_correction_requests (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    grade_id      INTEGER NOT NULL REFERENCES grades(id),
    requested_by  INTEGER NOT NULL REFERENCES users(id),
    requested_score INTEGER NOT NULL CHECK (requested_score BETWEEN 0 AND 100),
    reason        TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')) DEFAULT 'pending',
    reviewed_by   INTEGER REFERENCES users(id),
    reviewed_at   TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_grade_correction_status ON grade_correction_requests(status);

CREATE TABLE IF NOT EXISTS posts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    author_id     INTEGER NOT NULL REFERENCES users(id),
    title         TEXT NOT NULL,
    content       TEXT NOT NULL, 
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS post_attachments (
    post_id       INTEGER PRIMARY KEY REFERENCES posts(id) ON DELETE CASCADE,
    filename      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_post_attachments_filename ON post_attachments(filename);

CREATE TABLE IF NOT EXISTS app_secrets (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    csrf_key      TEXT NOT NULL
);

-- 세션 토큰은 해시값만 저장한다(원본 토큰은 보관하지 않음).
CREATE TABLE IF NOT EXISTS sessions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash    TEXT NOT NULL UNIQUE,
    user_id       INTEGER NOT NULL REFERENCES users(id),
    source_ip     TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at    TEXT NOT NULL,
    revoked_at    TEXT,
    revoked_by    INTEGER REFERENCES users(id),
    revoke_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- /files 에서 제공하는 실습용 파일. 여기에는 파일 이름만 저장한다.
CREATE TABLE IF NOT EXISTS files (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    filename      TEXT NOT NULL UNIQUE,
    description   TEXT,
    uploaded_by   INTEGER REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS ip_blocks (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ip            TEXT NOT NULL,
    reason        TEXT,
    blocked_by    INTEGER REFERENCES users(id),
    blocked_at    TEXT NOT NULL DEFAULT (datetime('now')),
    released_at   TEXT,
    released_by   INTEGER REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS idx_ip_blocks_ip ON ip_blocks(ip);
"""


def connect(timeout=2):
    conn = sqlite3.connect(DB_PATH, timeout=timeout)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

SEED_PASSWORDS = {
    "web": {"prof1":"prof-pass", "stu1":"stu1-pass", "stu2":"stu2-pass"},
    "honeypot":{"prof1":"prof1234", "stu1":"stu1-1234", "stu2":"stu2-1234"}
}

SEED_NOTICE = "중간고사 보느라 수고하셨습니다.\n\n성적 확인하시고 이의가 있으신 분은 게시판을 통해 이의 신청 문의 남겨주시기 바랍니다.\n\n감사합니다."
SYLLABUS = "syllabus.txt"
LEGACY_ATTACHMENT_SEPARATOR = "<br><br>첨부파일: "
LEGACY_ATTACHMENT = re.compile(r'<a href="/files/download\?name=([^"]+)">([^<]+)</a>')


def valid_filename(name):
    return (bool(name) and name not in {".", ".."}
            and len(name.encode()) <= 255
            and not re.search(r"[\x00-\x1f\x7f/\\]", name))


def seed(conn, service):
    """더미 계정과 데이터를 최초 1회만 삽입한다. 모든 값은 가상의 실습 데이터이다."""
    if conn.execute("SELECT 1 FROM users").fetchone():
        return

    pw_map = SEED_PASSWORDS[service]
    users = [
        ("prof1", "김교수", "professor"),
        ("stu1", "이공격", "student"),
        ("stu2", "김친구", "student"),
    ]
    for username, name, role in users:
        conn.execute(
            "INSERT INTO users (username, password, name, role) VALUES (?, ?, ?, ?)",
            (username, generate_password_hash(pw_map[username]), name, role),
        )
    uid = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}

    conn.execute("INSERT INTO courses (code, title, professor_id) VALUES (?, ?, ?)",
                 ("SEC101", "정보보호 및 보안", uid["prof1"]))
    cid = conn.execute("SELECT id FROM courses WHERE code = 'SEC101'").fetchone()["id"]

    for student, score in (("stu1", 45), ("stu2", 95)):
        cur = conn.execute(
            "INSERT INTO grades (student_id, course_id, score) VALUES (?, ?, ?)",
            (uid[student], cid, score))
        conn.execute(
            "INSERT INTO grade_history (grade_id, changed_by, old_score, new_score) "
            "VALUES (?, ?, NULL, ?)", (cur.lastrowid, uid["prof1"], score))

    conn.execute("INSERT INTO files (filename, description, uploaded_by) VALUES (?, ?, ?)",
                 (SYLLABUS, "강의계획서", uid["prof1"]))
    notice = conn.execute("INSERT INTO posts (author_id, title, content) VALUES (?, ?, ?)",
                          (uid["prof1"], "공지", SEED_NOTICE))


# files 테이블 시드와 짝을 이루는 실습용 파일 (파일명 -> 내용). 모두 가상의 더미 내용이다.
SEED_FILES = {
    SYLLABUS: "정보보호 및 보안 강의계획서 (실습용 더미 파일)\n"
              "- 과목코드: SEC101\n- 중간고사 일정은 게시판 공지를 참고하세요.\n",
}


def seed_files():
    """실습용 파일을 /files 에 만든다. 이미 있는 파일은 덮어쓰지 않는다."""
    for filename, content in SEED_FILES.items():
        try:
            # "x" 모드: 파일이 없을 때만 생성 (복원된 볼륨의 파일을 보존)
            with open(f"{FILES_DIR}/{filename}", "x", encoding="utf-8") as f:
                f.write(content)
        except FileExistsError:
            pass


def _upgrade(conn):
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if version not in (0, 1):
        return
    converted = False
    for user in conn.execute("SELECT id, password FROM users").fetchall():
        # 취약 버전 DB 초기화는 user_version을 보존한다. 기존 가입 비밀번호는 최대 72자이며 저장 해시는 이보다 길다.
        if version == 1 and len(user["password"]) > 72:
            continue
        conn.execute("UPDATE users SET password = ? WHERE id = ?",
                     (generate_password_hash(user["password"]), user["id"]))
        converted = True
    if version == 0 or converted:
        # 패치 전에 발급된 세션 행은 보존하되 새 인증을 거치게 한다.
        conn.execute("""UPDATE sessions SET revoked_at = datetime('now'), revoke_reason = 'patch_upgrade'
                        WHERE revoked_at IS NULL""")
    if version == 1:
        html_notice = SEED_NOTICE.replace("\n", "<br>")
        conn.execute("UPDATE posts SET content = ? WHERE title = '공지' AND content = ?",
                     (SEED_NOTICE, html_notice))
        return

    old_notice = (f'{SEED_NOTICE}<br>'
                  f'<a href="/files/download?name={SYLLABUS}">강의계획서 다운로드</a>')
    for post in conn.execute("SELECT id, content FROM posts").fetchall():
        whole = post["content"]
        if whole == old_notice:
            content, filename = SEED_NOTICE, SYLLABUS
        else:
            content, separator, markup = whole.rpartition(LEGACY_ATTACHMENT_SEPARATOR)
            match = LEGACY_ATTACHMENT.fullmatch(markup) if separator else None
            if not match:
                continue
            filename = unquote(match[1])
            if not valid_filename(filename) or match[2] != filename or quote(filename) != match[1]:
                continue
        # 과거 앱이 덧붙인 링크만 추출하고 나머지 본문은 텍스트로 유지한다.
        conn.execute("INSERT INTO post_attachments (post_id, filename) VALUES (?, ?)",
                     (post["id"], filename))
        conn.execute("UPDATE posts SET content = ? WHERE id = ?", (content, post["id"]))
    conn.execute("PRAGMA user_version = 1")


def init_db(service):
    """스키마와 시드를 준비하고 볼륨에 저장된 앱 비밀키를 반환한다."""
    with closing(connect(timeout=20)) as conn, conn:
        conn.execute("PRAGMA secure_delete = ON")
        conn.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        current = conn.execute("SELECT service FROM infrastructure").fetchone()
        if current is None:
            conn.execute("INSERT INTO infrastructure VALUES (?)", (service,))
        elif current["service"] != service:
            raise RuntimeError("앱과 데이터 볼륨의 서비스가 일치하지 않습니다.")
        _upgrade(conn)
        seed(conn, service)
        conn.execute("INSERT OR IGNORE INTO app_secrets VALUES (1, ?)", (secrets.token_hex(32),))
        key = conn.execute("SELECT csrf_key FROM app_secrets WHERE id = 1").fetchone()["csrf_key"]
    seed_files()
    return key


def reset_db(service):
    """실습 데이터만 시드 상태로 되돌리고 파일과 앱 비밀키를 보존한다."""
    with closing(connect(timeout=20)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        current = conn.execute("SELECT service FROM infrastructure").fetchone()
        if current is None or current["service"] != service:
            raise RuntimeError("앱과 데이터 볼륨의 서비스가 일치하지 않습니다.")
        seed_files()
        conn.execute("UPDATE ip_blocks SET released_at = datetime('now') WHERE released_at IS NULL")
        for table in ("sessions", "grade_correction_requests", "files", "post_attachments", "posts",
                      "grade_history", "grades", "courses", "users"):
            conn.execute(f"DELETE FROM {table}")
        seed(conn, service)
