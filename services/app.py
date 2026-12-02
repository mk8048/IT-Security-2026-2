import hmac
import os
import secrets
import sqlite3
from contextlib import closing

from flask import Flask, abort, g, jsonify, redirect, render_template, request, session
import db
import events
from audit import audit, emit
from auth import COOKIE_NAME, auth_bp, is_ip_blocked
from grades import grades_bp
from board import board_bp
from files import files_bp
SERVICE = os.environ["SERVICE_NAME"]
TRUSTED_GATEWAY = os.environ["TRUSTED_GATEWAY"]
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
app.config["SESSION_COOKIE_NAME"] = "csrf_session"
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.secret_key = db.init_db(SERVICE)
# 이 서비스 볼륨의 보안 이벤트 DB(/data/events.sqlite3) 준비. 앱 DB와 별도 파일이라 DB 초기화 후에도 남는다.
events.init()

@app.before_request
def trust_proxy():
    if request.remote_addr != TRUSTED_GATEWAY:
        if request.path == "/healthz" and request.remote_addr == "127.0.0.1":
            return None
        return jsonify(error="untrusted_proxy"), 403
    if request.path != "/healthz" and is_ip_blocked(request.headers.get("X-Forwarded-For", "")):
        return jsonify(error="ip_blocked"), 403


def _csrf_digest(nonce):
    token = request.cookies.get(COOKIE_NAME, "")
    return hmac.digest(app.secret_key.encode(), f"{nonce}:{token}".encode(), "sha256").hex()


def csrf_token():
    nonce = session.get("csrf_nonce")
    if nonce is None:
        nonce = session["csrf_nonce"] = secrets.token_urlsafe(32)
    return _csrf_digest(nonce)


@app.before_request
def validate_csrf():
    # [패치] 상태 변경 요청은 폼 토큰이 현재 세션에서 만든 값과 일치해야 처리한다.
    if request.endpoint is not None and request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        nonce = session.get("csrf_nonce")
        supplied = request.form.get("csrf_token", "")
        if not nonce or not hmac.compare_digest(supplied.encode(), _csrf_digest(nonce).encode()):
            abort(403, "폼을 새로 열고 다시 제출해 주세요.")


app.register_blueprint(auth_bp)
app.register_blueprint(grades_bp)
app.register_blueprint(board_bp)
app.register_blueprint(files_bp)


@app.after_request
def log_response(response):
    if request.remote_addr == TRUSTED_GATEWAY:
        response.headers["Cache-Control"] = "no-store"
        audit(SERVICE, request.environ, response.status_code, "served")
        record_security_events(response)
    return response


# 허니팟 행위 요약에 쓸 요청 값. 비밀번호 필드는 어떤 경우에도 넣지 않는다.
HONEYPOT_SUMMARY = {
    "auth.login": lambda: request.form.get("username"),
    "files.file_download": lambda: request.args.get("name"),
    "grades.update_grade": lambda: request.form.get("score"),
    "board.board_write": lambda: request.form.get("title"),
}
DOWNLOAD_RESULT = {200: "success", 400: "bad_request", 404: "not_found", 500: "error"}


def record_security_events(response):
    """응답 단계에서 판단할 수 있는 보안 이벤트를 한곳에서 남긴다.

    라우트마다 넣지 않고 여기서 처리해, 앞으로 추가될 라우트의 403도 자동으로 기록한다.
    로그인 결과와 성적 변경 전후 값은 라우트 안에서만 알 수 있어 auth.py·grades.py에서 남긴다.
    """
    status = response.status_code
    user = getattr(g, "user", None)
    who = {"user_id": user["id"], "role": user["role"]} if user else {}
    endpoint = request.endpoint

    # 권한 거부: 역할 불일치, 담당 과목이 아닌 성적 접근 등 모든 403
    if status == 403:
        emit("access_denied", status=status, result="denied", **who)

    # 파일 다운로드: 요청한 파일명(경로 조작 시도 포함)을 남긴다 (시나리오 ①)
    if endpoint == "files.file_download":
        emit("file_downloaded", summary=request.args.get("name", ""), status=status,
             result=DOWNLOAD_RESULT.get(status, "other"), **who)

    # 게시글 작성: 본문 요약을 남긴다 (시나리오 ③ 저장형 XSS 증거)
    location = response.headers.get("Location", "")
    if endpoint == "board.board_write" and status == 302 and location.startswith("/board/"):
        post_id = location.rsplit("/", 1)[-1]
        emit("post_created", target=f"post:{post_id}", summary=request.form.get("content", ""),
             status=status, result="success", **who)

    # [허니팟] 전환 후의 요청을 honeypot_activity로 기록해 같은 IP의 후속 행동을 확인한다.
    if SERVICE == "honeypot" and endpoint != "health":
        pick = HONEYPOT_SUMMARY.get(endpoint)
        emit("honeypot_activity", action=endpoint or "unknown", summary=pick() if pick else None,
             status=status, **who)


@app.get("/")
def index():
    if g.user is None:
        return redirect("/login")
    return render_template("home.html")


@app.get("/healthz")
def health():
    try:
        with closing(db.connect()) as conn:
            current = conn.execute("SELECT service FROM infrastructure").fetchone()
            if current is None or current["service"] != SERVICE:
                raise OSError("app storage does not match this service")
        if not all(os.access(path, os.W_OK) for path in (os.path.dirname(db.DB_PATH), db.FILES_DIR)):
            raise OSError("storage unavailable")
        return jsonify(service=SERVICE, status="ready")
    except (sqlite3.Error, OSError):
        return jsonify(service=SERVICE, status="unavailable"), 503


@app.get("/admin/events")
def admin_events():
    """교수만 자기 서비스의 감사 이벤트를 최신순으로 조회한다."""
    if g.user is None or g.user["role"] != "professor":
        abort(403)
    event_type = request.args.get("event_type", "").strip()[:40]
    source_ip = request.args.get("source_ip", "").strip()[:64]
    clauses, params = [], []
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type)
    if source_ip:
        clauses.append("source_ip = ?")
        params.append(source_ip)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with closing(events.connect()) as conn:
        rows = conn.execute(
            "SELECT timestamp, service, event_type, source_ip, method, path, account, "
            "rule_id, attack_type, action, summary, status, result, user_id, role, target "
            f"FROM events{where} ORDER BY id DESC LIMIT 100", params
        ).fetchall()
        types = [row[0] for row in conn.execute(
            "SELECT DISTINCT event_type FROM events ORDER BY event_type LIMIT 100"
        )]
    return render_template("admin_events.html", rows=rows, event_types=types,
                           selected_type=event_type, selected_ip=source_ip)

HONEYPOT_DISABLED = {"auth.signup","files.file_upload"}

@app.before_request
def block_honeypot_features():
    if SERVICE != "honeypot":
        return
    if request.endpoint in HONEYPOT_DISABLED:
        abort(404)
    if request.endpoint == "board.board_write" and request.method == "POST" \
        and request.files.get("file") and request.files["file"].filename:
        abort(404)

# 모든 템플릿에서 서비스 구분값을 쓸 수 있게 한다.
#   service: <body data-service>로 점검 스크립트가 web/honeypot을 식별하는 값
#   is_honeypot: 허니팟에서 실습 계정 표·재현 가이드·업로드 화면을 숨기는 데 사용
@app.context_processor
def inject_service():
    return {"service": SERVICE, "is_honeypot": SERVICE == "honeypot",
            "version_label": os.environ.get("APP_VERSION_LABEL", "패치 버전"),
            "csrf_token": csrf_token, "demo_reset_enabled": os.environ.get("DEMO_RESET_ENABLED") == "1"}
