import os
import sqlite3

from flask import Flask, jsonify, render_template, request, g, redirect, abort
from audit import audit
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
    return response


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
