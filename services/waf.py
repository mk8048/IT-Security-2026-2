"""미니 WAF 탐지 규칙.

gateway가 앱으로 전달하기 전에 요청의 경로·쿼리·폼 값·멀티파트 본문을 검사한다.
판단(차단·전환)과 기록은 gateway.py와 events.py가 하고, 이 모듈은 "무엇이 어떤 규칙에 걸렸는가"만 돌려준다.

- 오탐을 줄이기 위해 작은따옴표 하나만으로는 탐지하지 않는다(게시글 문장·이름의 따옴표 허용).
- 쿠키·Authorization 등 헤더는 검사하지 않는다.
- 비밀번호, CSRF 토큰, 멀티파트 탐지는 값 대신 필드 이름만 요약에 남긴다.
규칙 목록과 검증 방법은 docs/waf.md를 따른다.
"""
import re
from collections import namedtuple
from urllib.parse import parse_qsl, unquote_plus

Match = namedtuple("Match", "rule_id attack_type divertible field summary account")

SENSITIVE_FIELDS = {"password", "csrf_token", "multipart"}
LOGIN_FIELDS = {"username", "password"}

# 작은따옴표 뒤에 주석·결합·비교 조건 등 SQL 문법이 이어지는 경우 (예: prof1'--, ' or '1'='1)
# or/and는 뒤에 비교식이 올 때만 본다 ("'A' or 'B'" 같은 일반 문장은 통과)
_QUOTE_SQL = r"'\s*(--|#|/\*|;|=|\|\||\b(union|select)\b|\b(or|and)\s+('?\w+'?\s*(=|<|>)|\d))"
_SQLI = re.compile("|".join([
    _QUOTE_SQL,
    r"\bunion\s+(all\s+)?select\b",
    r"\bwhere\b\s+\S+\s*(=|\blike\b)",          # 예: 100 where 1=1 --
    r"\bor\s+\d+\s*=\s*\d+",                    # 예: or 1=1
    r";\s*(drop|delete|update|insert|attach)\b",
    r"\b(sqlite_master|sleep\s*\(|load_extension\s*\()",
]))
_XSS = re.compile("|".join([
    r"<\s*(script|svg|iframe|object|embed)\b",
    r"<[^>]*\bon[a-z]+\s*=",                    # 예: <img src=x onerror=...>
    r"javascript\s*:",
]))
_PATH = re.compile("|".join([
    r"\.\.[/\\]",
    r"[/\\]\.\.($|[/\\])",
    r"(^|[/\\=\"])(etc|proc)[/\\]",              # 예: /etc/passwd, filename="etc/..."
    r"\x00",
]))

# (규칙 ID, 공격 유형, 허니팟 전환 대상 여부, 적용 조건, 패턴)
# [WAF] 차단 모드에서 로그인 SQL Injection만 반복 횟수에 따라 허니팟으로 전환한다.
RULES = [
    ("SQLI-LOGIN-001", "sql_injection", True,
     lambda method, path, field: method == "POST" and path == "/login" and field in LOGIN_FIELDS, _SQLI),
    ("SQLI-002", "sql_injection", False, lambda method, path, field: True, _SQLI),
    ("XSS-001", "xss", False, lambda method, path, field: True, _XSS),
    ("PATH-001", "path_traversal", False, lambda method, path, field: True, _PATH),
]


def normalize(value):
    """이중 인코딩까지 풀고 소문자·공백을 정리한다 (예: %252e%252e%252f → ../)."""
    for _ in range(2):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return re.sub(r"\s+", " ", value).lower()


def request_values(environ, body):
    """검사할 (필드 이름, 값) 목록. 경로, 쿼리 매개변수, 폼 값, 멀티파트 본문 전체."""
    values = [("path", environ.get("PATH_INFO", ""))]
    values += parse_qsl(environ.get("QUERY_STRING", ""), keep_blank_values=True)
    content_type = environ.get("CONTENT_TYPE", "").lower()
    text = body.decode("utf-8", "replace") if body else ""
    if content_type.startswith("application/x-www-form-urlencoded"):
        values += parse_qsl(text, keep_blank_values=True)
    elif content_type.startswith("multipart/form-data"):
        # 업로드 파일명(경로 조작)과 HTML 파일 내용(스크립트)을 함께 검사한다
        values.append(("multipart", text))
    return values


def inspect(environ, body):
    """첫 번째로 걸린 규칙을 Match로 돌려준다. 걸린 것이 없으면 None."""
    method = environ.get("REQUEST_METHOD", "")
    path = environ.get("PATH_INFO", "")
    values = request_values(environ, body)
    username = next((value for field, value in values if field == "username"), None)
    for rule_id, attack_type, divertible, applies, pattern in RULES:
        for field, value in values:
            if applies(method, path, field) and pattern.search(normalize(value)):
                summary = f"{field.lower()} 필드" if field.lower() in SENSITIVE_FIELDS else value
                account = username if rule_id == "SQLI-LOGIN-001" else None
                return Match(rule_id, attack_type, divertible, field, summary, account)
    return None
