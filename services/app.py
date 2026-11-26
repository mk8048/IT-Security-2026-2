import os
import sqlite3

from flask import Flask, jsonify, render_template, request, g, redirect, abort
import events
from audit import audit, emit
from auth import auth_bp
from grades import grades_bp
from board import board_bp
from files import files_bp
from db import init_db

SERVICE = os.environ["SERVICE_NAME"] 
TRUSTED_GATEWAY = os.environ["TRUSTED_GATEWAY"]
DB = "/data/app.sqlite3"
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
init_db(SERVICE)
# 이 서비스 볼륨의 보안 이벤트 DB(/data/events.sqlite3) 준비. 앱 DB와 별도 파일이라 DB 초기화 후에도 남는다.
events.init()
app.register_blueprint(auth_bp)
app.register_blueprint(grades_bp)
app.register_blueprint(board_bp)
app.register_blueprint(files_bp)

@app.before_request
def trust_proxy():
    if request.remote_addr != TRUSTED_GATEWAY:
        if request.path == "/healthz" and request.remote_addr == "127.0.0.1":
            return None
        return jsonify(error="untrusted_proxy"), 403


@app.after_request
def log_response(response):
    if request.remote_addr == TRUSTED_GATEWAY:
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
    if endpoint == "board.board_write" and request.method == "POST" and status == 302:
        post_id = response.headers.get("Location", "").rsplit("/", 1)[-1]
        emit("post_created", target=f"post:{post_id}", summary=request.form.get("content", ""),
             status=status, result="success", **who)

    # 허니팟 행위: 전환된 공격자의 모든 요청을 반복 요청 분석용으로 남긴다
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
        with sqlite3.connect(DB, timeout=2) as db:
            assert db.execute("SELECT service FROM infrastructure").fetchone()[0] == SERVICE
        if not all(os.access(path, os.W_OK) for path in ("/data", "/files")):
            raise OSError("storage unavailable")
        return jsonify(service=SERVICE, status="ready")
    except (sqlite3.Error, AssertionError, OSError):
        return jsonify(service=SERVICE, status="unavailable"), 503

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
    return {"service": SERVICE, "is_honeypot": SERVICE == "honeypot"}
