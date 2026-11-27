import errno
import os
import sqlite3
import stat
from pathlib import Path

from flask import Blueprint, abort, g, redirect, render_template, request, send_file

import db
from auth import get_db, login_required, role_required

files_bp = Blueprint("files", __name__)
UPLOAD_FORMATS = {
    ".pdf": b"%PDF-",
    ".png": b"\x89PNG\r\n\x1a\n",
    ".jpg": b"\xff\xd8\xff",
    ".jpeg": b"\xff\xd8\xff",
}


def save_upload(upload):
    name = upload.filename
    if not db.valid_filename(name):
        abort(400, "파일 이름이 올바르지 않습니다.")
    suffix = Path(name).suffix.lower()
    if suffix != ".txt" and suffix not in UPLOAD_FORMATS:
        abort(400, "TXT, PDF, PNG, JPEG 파일을 선택해 주세요.")

    content = upload.read()
    if suffix == ".txt":
        try:
            content.decode("utf-8")
        except UnicodeDecodeError:
            abort(400, "TXT 파일은 UTF-8 형식이어야 합니다.")
        if b"\x00" in content:
            abort(400, "TXT 파일의 내용이 올바르지 않습니다.")
    elif not content.startswith(UPLOAD_FORMATS[suffix]):
        abort(400, "확장자와 파일 형식이 일치하지 않습니다.")

    path = Path(db.FILES_DIR) / name
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            stream.write(content)
    except FileExistsError:
        abort(409, "같은 이름의 파일이 이미 있습니다.")
    except OSError:
        if created:
            path.unlink(missing_ok=True)
        abort(500, "파일을 저장하지 못했습니다.")
    return path


@files_bp.route("/files")
@login_required
def file_list():
    rows = get_db().execute(
        """SELECT f.id, f.filename, f.description, u.name AS uploader
           FROM files f LEFT JOIN users u ON u.id = f.uploaded_by
           ORDER BY f.id"""
    ).fetchall()
    return render_template("files.html", rows=rows)


@files_bp.route("/files/download")
@login_required
def file_download():
    name = request.args.get("name", "")
    # [패치] 요청 경로를 그대로 열던 방식에서 DB에 등록된 단일 파일명만 허용하도록 변경했다.
    if not db.valid_filename(name):
        abort(400, "파일 이름이 올바르지 않습니다.")
    registered = get_db().execute(
        """SELECT 1 FROM files WHERE filename = ?
           UNION ALL SELECT 1 FROM post_attachments WHERE filename = ?
           LIMIT 1""", (name, name),
    ).fetchone()
    if registered is None:
        abort(404)

    try:
        # 등록된 이름이라도 심볼릭 링크를 따라 저장소 밖의 파일을 열지 않는다.
        descriptor = os.open(Path(db.FILES_DIR) / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno in {errno.ENOENT, errno.ELOOP, errno.EACCES}:
            abort(404)
        abort(500, "파일을 열지 못했습니다.")
    stream = os.fdopen(descriptor, "rb")
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            abort(404)
        response = send_file(stream, mimetype="application/octet-stream", as_attachment=True,
                             download_name=name)
    except Exception:
        stream.close()
        raise
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@files_bp.route("/files", methods=["POST"])
@role_required("professor", "admin")
def file_upload():
    upload = request.files.get("file")
    description = request.form.get("description", "")
    if upload is None or not upload.filename:
        abort(400, "업로드할 파일을 선택해 주세요.")

    conn = get_db()
    saved = save_upload(upload)
    try:
        with conn:
            # [패치] 파일명과 설명에 따옴표가 있어도 SQL 문장이 바뀌지 않도록 바인딩한다.
            conn.execute(
                "INSERT INTO files (filename, description, uploaded_by) VALUES (?, ?, ?)",
                (saved.name, description, g.user["id"]),
            )
    except sqlite3.IntegrityError:
        saved.unlink(missing_ok=True)
        abort(409, "같은 이름의 파일이 이미 등록되어 있습니다.")
    except sqlite3.Error:
        saved.unlink(missing_ok=True)
        abort(500, "자료를 등록하지 못했습니다.")
    return redirect("/files")
