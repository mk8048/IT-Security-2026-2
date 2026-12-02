import re
import sqlite3

from flask import Blueprint, abort, g, redirect, render_template, request

from audit import emit
from auth import client_ip, get_db, role_required

grades_bp = Blueprint("grades", __name__)


# ---------- 학생: 본인 성적 ----------
@grades_bp.route("/grades")
@role_required("student")
def my_grades():
    rows = get_db().execute(
        """SELECT gr.id, c.code, c.title, gr.score, gr.updated_at
           FROM grades gr JOIN courses c ON c.id = gr.course_id
           WHERE gr.student_id = ?""",
        (g.user["id"],),
    ).fetchall()
    return render_template("grades.html", rows=rows)


@grades_bp.route("/grades/<int:grade_id>")
@role_required("student")
def grade_detail(grade_id):
    # [패치] 예전에는 성적 ID만 확인했다. 이제 로그인한 학생 ID까지 일치해야 조회된다.
    row = get_db().execute(
        """SELECT gr.id, u.username, u.name, c.code, c.title, gr.score, gr.updated_at
           FROM grades gr
           JOIN users u ON u.id = gr.student_id
           JOIN courses c ON c.id = gr.course_id
           WHERE gr.id = ? AND gr.student_id = ?""",
        (grade_id, g.user["id"]),
    ).fetchone()
    if row is None:
        abort(404)
    return render_template("grade_detail.html", row=row)

# ---------- 교수: 담당 과목 목록 ----------
@grades_bp.route("/courses")
@role_required("professor")
def course_index():
    if not g.nav_courses:
        return render_template("course_grades.html", course=None, rows=[])
    return redirect(f"/courses/{g.nav_courses[0]['id']}/grades")

# ---------- 교수: 담당 과목 성적 목록 ----------
@grades_bp.route("/courses/<int:course_id>/grades")
@role_required("professor")
def course_grades(course_id):
    conn = get_db()
    course = conn.execute(
        "SELECT id, code, title FROM courses WHERE id = ? AND professor_id = ?",
        (course_id, g.user["id"]),
    ).fetchone()
    if course is None:
        abort(403)   # 담당 과목이 아니면 거부

    rows = conn.execute(
        """SELECT gr.id, u.username, u.name, gr.score, gr.updated_at
           FROM grades gr JOIN users u ON u.id = gr.student_id
           WHERE gr.course_id = ?""",
        (course_id,),
    ).fetchall()
    return render_template("course_grades.html", course=course, rows=rows)


# ---------- 교수: 성적 수정 ----------
@grades_bp.route("/grades/<int:grade_id>", methods=["POST"])
@role_required("professor")
def update_grade(grade_id):
    conn = get_db()
    raw_score = request.form.get("score", "").strip()
    score = int(raw_score) if re.fullmatch(r"[0-9]{1,3}", raw_score) else None
    who = {"user_id": g.user["id"], "role": g.user["role"]}
    try:
        with conn:
            conn.execute("BEGIN IMMEDIATE")
            target = conn.execute(
                """SELECT gr.score, gr.course_id, u.username, c.code
                   FROM grades gr JOIN courses c ON c.id = gr.course_id
                   JOIN users u ON u.id = gr.student_id
                   WHERE gr.id = ? AND c.professor_id = ?""",
                (grade_id, g.user["id"]),
            ).fetchone()
            if target is None:
                abort(403)
            if score is None or score > 100:
                abort(400, "점수는 0부터 100까지의 정수를 입력해 주세요.")
            # [패치] 점수와 성적 ID를 각각 바인딩해 점수 입력이 수정 대상을 바꿀 수 없게 한다.
            conn.execute(
                "UPDATE grades SET score = ?, updated_at = datetime('now') WHERE id = ?",
                (score, grade_id),
            )
            if score != target["score"]:
                conn.execute(
                    """INSERT INTO grade_history
                       (grade_id, changed_by, old_score, new_score, source_ip)
                       VALUES (?, ?, ?, ?, ?)""",
                    (grade_id, g.user["id"], target["score"], score, client_ip()),
                )
    except sqlite3.Error:
        emit("grade_changed", target=f"grade:{grade_id}", result="error", status=500, **who)
        abort(500, "성적을 변경하지 못했습니다.")

    if score != target["score"]:
        emit("grade_changed", target=f"{target['username']}/{target['code']}",
             old_value=target["score"], new_value=score, result="success", status=302, **who)
    return redirect(f"/courses/{target['course_id']}/grades")
