import http.client
import json
import os
import re
import sqlite3
from http import HTTPStatus

import events
import waf
from audit import audit

TARGET = os.environ.get("GATEWAY_TARGET", "web")
if TARGET not in {"web", "honeypot"}:
    raise ValueError("GATEWAY_TARGET must be web or honeypot")
# WAF 동작 모드. 요청 헤더·쿠키·쿼리로는 바꿀 수 없는 고정 설정이다.
#   off:     검사하지 않음 (WAF를 끈 상태에서 코드 패치 효과만 검증할 때)
#   monitor: 탐지해서 기록만 하고 통과 (시나리오 ①~⑥: 공격은 성공하고 흔적만 남음)
#   block:   일반 공격은 차단, 로그인 SQL Injection 반복은 3회차부터 허니팟 전환 (시나리오 ⑦ 이후)
WAF_MODE = os.environ.get("WAF_MODE", "monitor")
if WAF_MODE not in {"off", "monitor", "block"}:
    raise ValueError("WAF_MODE must be off, monitor or block")
NGINX = "172.29.240.2"
BIND = "172.29.240.3"
LIMIT = 1024 * 1024
RESPONSE_LIMIT = 4 * LIMIT
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
       "te", "trailer", "transfer-encoding", "upgrade"}

# 보안 이벤트 저장소(/data/events.sqlite3) 테이블 준비. WAF 탐지·차단·전환을 여기에 기록한다.
events.init()


def filtered(headers):
    excluded = HOP | {token.strip().lower() for key, value in headers
                      if key.lower() == "connection" for token in value.split(",")}
    return [(key, value) for key, value in headers if key.lower() not in excluded]


def read_body(environ):
    """요청 본문을 한 번만 읽는다. WAF 검사와 백엔드 전달에 같은 본문을 쓴다.

    반환값: (오류 응답 또는 None, 본문)
    """
    try:
        length = int(environ.get("CONTENT_LENGTH") or "0")
    except ValueError:
        return (400, [], b"Invalid content length\n"), b""
    if length < 0 or length > LIMIT:
        return (413, [], b"Request too large\n"), b""
    if environ.get("CONTENT_LENGTH"):
        body = environ["wsgi.input"].read(length)
    elif environ.get("wsgi.input_terminated"):
        body = environ["wsgi.input"].read(LIMIT + 1)
    else:
        body = b""
    if len(body) > LIMIT:
        return (413, [], b"Request too large\n"), b""
    if environ.get("CONTENT_LENGTH") and len(body) != length:
        return (400, [], b"Incomplete body\n"), b""
    return None, body


def proxy(environ, body=None, target=None):
    """요청을 target(web 또는 honeypot)으로 전달한다. body를 주지 않으면 여기서 읽는다."""
    target = target or TARGET
    raw = environ.get("RAW_URI", environ.get("PATH_INFO", "/"))
    if not raw.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return 400, [], b"Invalid request target\n"
    if body is None:
        error, body = read_body(environ)
        if error:
            return error
    length = len(body)
    headers = [(key[5:].replace("_", "-"), value) for key, value in environ.items()
               if key.startswith("HTTP_")]
    headers = [(key, value) for key, value in filtered(headers)
               if key.lower() not in {"host", "content-length", "forwarded", "x-real-ip"}
               and not key.lower().startswith("x-forwarded-")
               and key.lower() != "x-request-id"]
    headers += [("Host", target), ("Content-Length", str(length)),
                ("X-Forwarded-For", environ["HTTP_X_FORWARDED_FOR"]),
                ("X-Forwarded-Proto", "http"),
                ("X-Request-ID", environ["HTTP_X_REQUEST_ID"])]
    if environ.get("CONTENT_TYPE"):
        headers.append(("Content-Type", environ["CONTENT_TYPE"]))
    conn = http.client.HTTPConnection(target, 8000, timeout=5)
    try:
        conn.putrequest(environ["REQUEST_METHOD"], raw, skip_host=True, skip_accept_encoding=True)
        for key, value in headers:
            conn.putheader(key, value)
        conn.endheaders(body)
        response = conn.getresponse()
        data = response.read(RESPONSE_LIMIT + 1)
        if len(data) > RESPONSE_LIMIT:
            return 502, [], b"Backend response too large\n"
        return response.status, filtered(response.getheaders()), data
    except (OSError, http.client.HTTPException):
        return 502, [], b"Backend unavailable\n"
    finally:
        conn.close()


def ready():
    for service in ("web", "honeypot"):
        conn = http.client.HTTPConnection(service, 8000, timeout=2)
        try:
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            if response.status != 200 or json.loads(response.read(4096))["service"] != service:
                return False
        except (OSError, http.client.HTTPException, ValueError, KeyError):
            return False
        finally:
            conn.close()
    return os.access("/data", os.W_OK)


BLOCK_PAGE = ("<!doctype html><meta charset=\"utf-8\"><title>요청 차단</title>"
              "<h1>요청이 보안 정책에 의해 차단되었습니다.</h1><p>요청 ID: {request_id}</p>")


def _note(environ, match, action):
    # 차단·전환 판단에 쓰지 않는 탐지 기록(monitor 모드, 이미 전환된 IP). 횟수 집계에서 제외된다.
    events.record("attack_detected", environ=environ, service="gateway", rule_id=match.rule_id,
                  attack_type=match.attack_type, account=match.account, summary=match.summary,
                  action=action)


def route(environ, body):
    """요청을 보낼 곳을 정한다: "web", "honeypot" 또는 None(차단).

    순서: 전체 허니팟 고정(GATEWAY_TARGET) → IP 전환 상태 → WAF 모드 → 규칙 검사.
    전환 판단은 앱에 전달하기 전에 끝낸다(제안서 §3 WAF 처리 기준).
    """
    if TARGET == "honeypot":
        return "honeypot"           # 점검용 전체 전환 (check_routes.sh)
    ip = environ.get("HTTP_X_FORWARDED_FOR", "")
    try:
        diverted = events.is_diverted(ip)
    except sqlite3.Error:
        diverted = False            # 전환 상태를 읽지 못하면 정상 경로로 둔다
    match = waf.inspect(environ, body) if WAF_MODE != "off" else None
    if diverted:
        # 전환된 IP는 이후 요청도 허니팟으로 보낸다 (허니팟 세션이 web에서는 무효이기 때문)
        if match:
            _note(environ, match, "in_honeypot")
        return "honeypot"
    if match is None:
        return "web"
    if WAF_MODE == "monitor":
        _note(environ, match, "monitored")
        return "web"
    try:
        _, action = events.record_attack(environ, rule_id=match.rule_id, attack_type=match.attack_type,
                                         account=match.account, summary=match.summary,
                                         divertible=match.divertible)
    except sqlite3.Error:
        return None                 # 기록에 실패해도 차단 모드에서는 막는다
    return "honeypot" if action == "diverted" else None


class Gateway:
    """요청 검사(WAF)와 web·honeypot 분기를 하는 WSGI 게이트웨이."""
    # shortcut: bounded buffered HTTP only; add streaming/WebSocket support when required.
    def __call__(self, environ, start_response):
        if environ.get("PATH_INFO") == "/healthz" and environ.get("REMOTE_ADDR") in {NGINX, BIND}:
            status = 200 if ready() else 503
            data = json.dumps({"service": "gateway", "status": "ready" if status == 200 else "unavailable"}).encode()
            start_response(f"{status} {HTTPStatus(status).phrase}", [("Content-Type", "application/json")])
            return [data]
        if (environ.get("REMOTE_ADDR") != NGINX
                or not re.fullmatch(r"[0-9a-f]{32}", environ.get("HTTP_X_REQUEST_ID", ""))):
            start_response("403 Forbidden", [("Content-Type", "text/plain")])
            return [b"Untrusted proxy\n"]
        error, body = read_body(environ)
        if error:
            (status, headers, data), result = error, "rejected"
        else:
            target = route(environ, body)
            if target is None:
                status, result = 403, "blocked"
                headers = [("Content-Type", "text/html; charset=utf-8")]
                data = BLOCK_PAGE.format(request_id=environ["HTTP_X_REQUEST_ID"]).encode()
            else:
                status, headers, data = proxy(environ, body, target)
                result = "forwarded_to_" + target if status != 502 else "backend_error"
        headers = [(key, value) for key, value in headers if key.lower() != "x-request-id"]
        headers.append(("X-Request-ID", environ["HTTP_X_REQUEST_ID"]))
        audit("gateway", environ, status, result)
        start_response(f"{status} {http.client.responses.get(status, 'Unknown')}", headers)
        return [data]


app = Gateway()
