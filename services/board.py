import sqlite3

from flask import Blueprint, abort, g, redirect, render_template, request

from auth import get_db, login_required
from files import save_upload

board_bp = Blueprint("board", __name__)


# ---------- 목록 ----------
@board_bp.route("/board")
@login_required
def board_list():
    rows = get_db().execute(
        """SELECT p.id, p.title, u.name || ' (' || u.username || ')' AS author, p.created_at
           FROM posts p JOIN users u ON u.id = p.author_id
           ORDER BY p.id DESC"""
    ).fetchall()
    return render_template("board.html", rows=rows)


# ---------- 상세 ----------
@board_bp.route("/board/<int:post_id>")
@login_required
def board_detail(post_id):
    post = get_db().execute(
        """SELECT p.id, p.title, p.content, u.name || ' (' || u.username || ')' AS author, p.created_at, a.filename
           FROM posts p JOIN users u ON u.id = p.author_id
           LEFT JOIN post_attachments a ON a.post_id = p.id
           WHERE p.id = ?""",
        (post_id,),
    ).fetchone()
    if post is None:
        abort(404)
    return render_template("post.html", post=post)


# ---------- 작성 ----------
@board_bp.route("/board/write", methods=["GET", "POST"])
@login_required
def board_write():
    if request.method == "GET":
        return render_template("board_write.html")

    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()
    if not title or not content:
        return render_template("board_write.html", title = title, content = content,
                               error="제목과 내용을 입력하세요."), 400

    conn = get_db()
    upload = request.files.get("file")
    saved = save_upload(upload) if upload is not None and upload.filename else None
    try:
        with conn:
            cur = conn.execute(
                "INSERT INTO posts (author_id, title, content) VALUES (?, ?, ?)",
                (g.user["id"], title, content),
            )
            if saved:
                # [패치] 본문에 첨부 링크를 덧붙이던 방식에서 파일명을 별도 저장하는 방식으로 바꿨다.
                conn.execute("INSERT INTO post_attachments (post_id, filename) VALUES (?, ?)",
                             (cur.lastrowid, saved.name))
    except sqlite3.Error:
        if saved:
            saved.unlink(missing_ok=True)
        abort(500, "게시글을 저장하지 못했습니다.")
    return redirect(f"/board/{cur.lastrowid}")
