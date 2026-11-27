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


@grades_bp.post("/grade-corrections")
@role_required("student", "professor")
def request_correction():
    raw_grade = request.form.get("grade_id", "")
    raw_score = request.form.get("requested_score", "").strip()
    reason = request.form.get("reason", "").strip()[:300]
    if not raw_grade.isdigit() or not re.fullmatch(r"[0-9]{1,3}", raw_score) or not reason:
        abort(400, "정정 요청 값을 확인해 주세요.")
    grade_id, score = int(raw_grade), int(raw_score)
    if score > 100:
        abort(400, "점수는 0부터 100까지의 정수여야 합니다.")
    conn = get_db()
    allowed = conn.execute(
        "SELECT gr.id FROM grades gr JOIN courses c ON c.id = gr.course_id "
        "WHERE gr.id = ? AND (gr.student_id = ? OR c.professor_id = ?)",
        (grade_id, g.user["id"], g.user["id"]),
    ).fetchone()
    if allowed is None:
        abort(403)
    with conn:
        conn.execute(
            "INSERT INTO grade_correction_requests "
            "(grade_id, requested_by, requested_score, reason) VALUES (?, ?, ?, ?)",
            (grade_id, g.user["id"], score, reason),
        )
    return redirect(request.referrer or "/")


@grades_bp.get("/admin/grade-corrections")
@role_required("professor", "admin")
def correction_requests():
    rows = get_db().execute(
        "SELECT r.id, r.grade_id, r.requested_score, r.reason, r.status, r.created_at, "
        "u.username AS requester, s.username AS student, c.code "
        "FROM grade_correction_requests r JOIN users u ON u.id = r.requested_by "
        "JOIN grades g ON g.id = r.grade_id JOIN users s ON s.id = g.student_id "
        "JOIN courses c ON c.id = g.course_id ORDER BY r.id DESC"
    ).fetchall()
    return render_template("grade_corrections.html", rows=rows)


@grades_bp.post("/admin/grade-corrections/<int:request_id>/approve")
@role_required("professor", "admin")
def approve_correction(request_id):
    conn = get_db()
    with conn:
        row = conn.execute(
            "SELECT r.id, r.grade_id, r.requested_score, r.status, g.score, u.username, c.code "
            "FROM grade_correction_requests r JOIN grades g ON g.id = r.grade_id "
            "JOIN users u ON u.id = g.student_id JOIN courses c ON c.id = g.course_id "
            "WHERE r.id = ?", (request_id,)
        ).fetchone()
        if row is None or row["status"] != "pending":
            abort(404)
        conn.execute("UPDATE grades SET score=?, updated_at=datetime('now') WHERE id=?",
                     (row["requested_score"], row["grade_id"]))
        conn.execute(
            "INSERT INTO grade_history (grade_id, changed_by, old_score, new_score, source_ip) "
            "VALUES (?, ?, ?, ?, ?)",
            (row["grade_id"], g.user["id"], row["score"], row["requested_score"], client_ip()),
        )
        conn.execute(
            "UPDATE grade_correction_requests SET status='approved', reviewed_by=?, reviewed_at=datetime('now') WHERE id=?",
            (g.user["id"], request_id),
        )
    emit("grade_correction_approved", target=f"{row['username']}/{row['code']}",
         old_value=row["score"], new_value=row["requested_score"], result="success", status=302,
         user_id=g.user["id"], role=g.user["role"])
    return redirect("/admin/grade-corrections")
