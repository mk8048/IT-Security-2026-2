import json
import os
from datetime import datetime, timezone


def audit(service, environ, status, result):
    # Only these fields are collected; credentials, query and body stay out.
    print(json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "request_id": environ.get("HTTP_X_REQUEST_ID", ""),
        "service": service,
        "event_type": "http_request",
        "source_ip": environ.get("HTTP_X_FORWARDED_FOR", environ.get("REMOTE_ADDR", "")),
        "method": environ.get("REQUEST_METHOD", ""),
        "path": environ.get("PATH_INFO", "")[:200],
        "status": status,
        "result": result,
    }), flush=True)


def emit(event_type, **fields):
    """앱(web·honeypot)의 보안 이벤트를 자기 볼륨의 이벤트 DB와 stdout에 남긴다.

    다른 서비스로 보내지 않는다(앱→gateway 경로는 격리상 막혀 있어야 함).
    서비스 이름은 SERVICE_NAME, 출발지 IP는 신뢰 gateway를 확인한 auth.client_ip()를 쓴다.
    필드는 events.EXTRA_FIELDS만 받으며 비밀번호·토큰은 넘기지 않는다(docs/event-schema.md).
    gateway는 Flask를 쓰지 않으므로 Flask·auth는 이 함수 안에서만 불러온다.
    """
    from flask import request

    import events
    from auth import client_ip
    return events.record(event_type, environ=request.environ,
                         service=os.environ.get("SERVICE_NAME", ""), source_ip=client_ip(), **fields)
