import hashlib
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Blueprint, abort, g, make_response, redirect,
                   render_template, request, session)
from werkzeug.security import check_password_hash, generate_password_hash

import db
from audit import emit

auth_bp = Blueprint("auth", __name__)

TRUSTED_GATEWAY = os.environ["TRUSTED_GATEWAY"]
COOKIE_NAME = "session_token"
SESSION_HOURS = 2


def get_db():
    """요청당 하나의 연결을 g에 보관한다."""
    if "db" not in g:
        g.db = db.connect()
    return g.db


@auth_bp.teardown_app_request
def close_db(exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> str:
    # SQLite datetime('now')와 같은 형식(UTC)이라 문자열 비교가 가능하다.
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def client_ip() -> str:
    # 앱은 gateway 뒤에 있으므로 remote_addr은 gateway IP이다.
    # nginx가 X-Forwarded-For를 $remote_addr 단일 값으로 덮어쓰고 gateway가
    # 클라이언트 제공 값을 제거하므로, 신뢰하는 gateway에서 온 요청에 한해 이 값을 쓴다.
    if request.remote_addr == TRUSTED_GATEWAY:
        forwarded = request.headers.get("X-Forwarded-For", "").strip()
        if forwarded:
            return forwarded
    return request.remote_addr or ""


# ---------- 세션 검증 (모든 요청 전에 실행) ----------
@auth_bp.before_app_request
def load_user():
    g.user = None
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return
    # 세션 검증은 매개변수 바인딩으로 안전하게 구현
    conn = get_db()
    g.user = conn.execute(
        """SELECT u.id, u.username, u.name, u.role
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = ?
             AND u.role IN ('student', 'professor')
             AND s.revoked_at IS NULL
             AND s.expires_at > ?""",
        (_hash(token), _now()),
    ).fetchone()

    # 교수 메뉴용: 담당 과목 목록
    if g.user is not None and g.user["role"] == "professor":
        g.nav_courses = conn.execute(
            "SELECT id, code, title FROM courses WHERE professor_id = ? ORDER BY code",
            (g.user["id"],),
        ).fetchall()


def is_ip_blocked(ip):
    row = get_db().execute(
        "SELECT 1 FROM ip_blocks WHERE ip = ? AND released_at IS NULL",
        (ip,),
    ).fetchone()
    return row is not None


# ---------- 데코레이터 ----------
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect("/login")
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            # 역할은 DB(users.role)에서 읽은 g.user 기준으로만 판단
            if g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ---------- 로그인 ----------
@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    if is_ip_blocked(client_ip()):
        emit("access_denied", status=403, result="ip_blocked")
        return render_template("login.html", error="접속이 차단된 출발지입니다."), 403
    conn = get_db()

    try:
        # [패치] 아이디는 SQL 매개변수로 조회하고, 비밀번호는 저장된 해시와 대조한다.
        user = conn.execute(
            "SELECT id, role, password FROM users WHERE username = ? AND role IN ('student', 'professor')",
            (username,),
        ).fetchone()
        if user is None or len(password) > 72 or not check_password_hash(user["password"], password):
            emit("login_attempt", account=username, auth_result="fail", status=401)
            return render_template("login.html",
                                   error="아이디 또는 비밀번호가 올바르지 않습니다."), 401

        token = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
        with conn:
            previous = request.cookies.get(COOKIE_NAME)
            if previous:
                conn.execute(
                    "UPDATE sessions SET revoked_at = ?, revoke_reason = 'login_replaced' "
                    "WHERE token_hash = ? AND revoked_at IS NULL",
                    (_now(), _hash(previous)),
                )
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, source_ip, expires_at) "
                "VALUES (?, ?, ?, ?)",
                (_hash(token), user["id"], client_ip(), expires),
            )
    except sqlite3.Error:
        emit("login_attempt", account=username, auth_result="error", status=500)
        return render_template("login.html", error="로그인을 완료하지 못했습니다."), 500

    emit("login_attempt", account=username, auth_result="success", status=302,
         user_id=user["id"], role=user["role"], result="ok")

    resp = make_response(redirect("/"))
    session.pop("csrf_nonce", None)
    resp.set_cookie(COOKIE_NAME, token, httponly=True, samesite="Lax",
                    max_age=SESSION_HOURS * 3600)
    return resp


@auth_bp.route("/password/change", methods=["GET", "POST"])
@role_required("professor")
def change_password():
    if request.method == "GET":
        return render_template("password_change.html")

    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirmation = request.form.get("new_password_confirmation", "")
    stored = get_db().execute("SELECT password FROM users WHERE id = ?", (g.user["id"],)).fetchone()
    error = None
    if stored is None or not check_password_hash(stored["password"], current):
        error = "현재 비밀번호가 올바르지 않습니다."
    elif not 4 <= len(new) <= 72:
        error = "새 비밀번호는 4~72자여야 합니다."
    elif new != confirmation:
        error = "새 비밀번호가 일치하지 않습니다."
    if error:
        return render_template("password_change.html", error=error), 400

    with get_db():
        get_db().execute("UPDATE users SET password = ? WHERE id = ?",
                         (generate_password_hash(new), g.user["id"]))
    emit("password_changed", result="success", status=302,
         user_id=g.user["id"], role=g.user["role"])
    return redirect("/")


@auth_bp.route("/db/reset", methods=["POST"])
def reset_database():
    if os.environ.get("DEMO_RESET_ENABLED") != "1":
        abort(404)
    db.reset_db(os.environ["SERVICE_NAME"])
    g.user = None
    return render_template("login.html", message="DB를 초기 시드 상태로 복구했습니다."), 200


@auth_bp.route("/db/reset", methods=["GET"])
def reset_database_confirm():
    if os.environ.get("DEMO_RESET_ENABLED") != "1":
        abort(404)
    return render_template("reset_confirm.html")


@auth_bp.get("/admin/security")
@role_required("professor")
def security_console():
    conn = get_db()
    return render_template(
        "security_console.html",
        sessions=conn.execute(
            "SELECT s.id, u.username, u.name, s.source_ip, s.created_at, s.expires_at "
            "FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.revoked_at IS NULL AND u.role IN ('student', 'professor') ORDER BY s.created_at DESC"
        ).fetchall(),
        grades=conn.execute(
            "SELECT gr.id, u.username, c.code, gr.score "
            "FROM grades gr JOIN users u ON u.id = gr.student_id "
            "JOIN courses c ON c.id = gr.course_id ORDER BY gr.id"
        ).fetchall(),
        blocks=conn.execute("SELECT ip, reason, blocked_at, released_at FROM ip_blocks WHERE released_at IS NULL ORDER BY blocked_at DESC").fetchall(),
    )


@auth_bp.post("/admin/sessions/<int:session_id>/revoke")
@role_required("professor")
def revoke_session(session_id):
    conn = get_db()
    with conn:
        changed = conn.execute(
            "UPDATE sessions SET revoked_at=datetime('now'), revoked_by=?, revoke_reason='admin_response' "
            "WHERE id=? AND revoked_at IS NULL", (g.user["id"], session_id)
        ).rowcount
    emit("session_revoked", target=f"session:{session_id}", result="success" if changed else "not_found", status=302,
         user_id=g.user["id"], role=g.user["role"])
    return redirect("/admin/security")


@auth_bp.post("/admin/grades/<int:grade_id>/restore")
@role_required("professor")
def restore_grade(grade_id):
    conn = get_db()
    baseline = conn.execute(
        "SELECT new_score FROM grade_history WHERE grade_id=? ORDER BY id LIMIT 1", (grade_id,)
    ).fetchone()
    current = conn.execute("SELECT score FROM grades WHERE id=?", (grade_id,)).fetchone()
    if baseline is None or current is None:
        abort(404)
    with conn:
        conn.execute("UPDATE grades SET score=?, updated_at=datetime('now') WHERE id=?", (baseline["new_score"], grade_id))
        conn.execute(
            "INSERT INTO grade_history (grade_id, changed_by, old_score, new_score, source_ip) VALUES (?, ?, ?, ?, ?)",
            (grade_id, g.user["id"], current["score"], baseline["new_score"], client_ip()),
        )
    emit("grade_restored", target=f"grade:{grade_id}", old_value=current["score"], new_value=baseline["new_score"],
         result="success", status=302, user_id=g.user["id"], role=g.user["role"])
    return redirect("/admin/security")


@auth_bp.post("/admin/ip-blocks")
@role_required("professor")
def block_ip():
    ip = request.form.get("ip", "").strip()
    reason = request.form.get("reason", "admin_response").strip()[:100]
    if not re.fullmatch(r"[0-9A-Fa-f:.]{3,45}", ip):
        abort(400, "IP 주소가 올바르지 않습니다.")
    with get_db():
        get_db().execute("INSERT INTO ip_blocks (ip, reason, blocked_by) VALUES (?, ?, ?)", (ip, reason, g.user["id"]))
    emit("ip_blocked", target=ip, summary=reason, result="success", status=302,
         user_id=g.user["id"], role=g.user["role"])
    return redirect("/admin/security")


@auth_bp.post("/admin/ip-blocks/<path:ip>/release")
@role_required("professor")
def release_ip(ip):
    with get_db():
        changed = get_db().execute("UPDATE ip_blocks SET released_at=datetime('now'), released_by=? WHERE ip=? AND released_at IS NULL",
                                   (g.user["id"], ip)).rowcount
    emit("ip_unblocked", target=ip, result="success" if changed else "not_found", status=302,
         user_id=g.user["id"], role=g.user["role"])
    return redirect("/admin/security")


# ---------- 회원가입 ----------
USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")


@auth_bp.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return render_template("signup.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")
    name = request.form.get("name", "").strip()

    error = None
    if not USERNAME_RE.fullmatch(username):
        error = "아이디는 영문·숫자·밑줄 3~20자여야 합니다."
    elif not 4 <= len(password) <= 72:
        error = "비밀번호는 4~72자여야 합니다."
    elif not 1 <= len(name) <= 30:
        error = "이름은 1~30자여야 합니다."
    if error:
        return render_template("signup.html", error=error), 400

    conn = get_db()
    try:
        # 역할은 요청값을 받지 않고 서버에서 student로 고정한다(권한 상승 방지).
        conn.execute(
            "INSERT INTO users (username, password, name, role) VALUES (?, ?, ?, 'student')",
            (username, generate_password_hash(password), name),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return render_template("signup.html", error="이미 사용 중인 아이디입니다."), 409
    return redirect("/login")


# ---------- 로그아웃 ----------
@auth_bp.route("/logout", methods=["POST"])
def logout():
    token = request.cookies.get(COOKIE_NAME)
    if token and g.user is not None:
        conn = get_db()
        conn.execute(
            "UPDATE sessions SET revoked_at=?, revoked_by=?, revoke_reason='logout' "
            "WHERE token_hash=? AND revoked_at IS NULL",
            (_now(), g.user["id"], _hash(token)),
        )
        conn.commit()
    resp = make_response(redirect("/login"))
    session.pop("csrf_nonce", None)
    resp.delete_cookie(COOKIE_NAME)
    return resp
