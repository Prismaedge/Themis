#!/usr/bin/env python3
"""Extract redacted Gemini messages from confirmed batchexecute history records.

Only hNvQHb conversation-history responses are treated as chat messages. Sidebar
lists, recommendations, model state, cookies, and request credentials are ignored.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Iterator
from urllib import request as urlrequest
from urllib.parse import parse_qs, urlparse

MAX_MESSAGES = 5000
MAX_CONTENT = 64_000
MAX_REQUEST_BYTES = 900_000

REDACTIONS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.S), "[PRIVATE_KEY_REDACTED]"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), "[AWS_ACCESS_KEY_REDACTED]"),
    (re.compile(r"\bAIza[A-Za-z0-9_-]{30,}\b"), "[GOOGLE_API_KEY_REDACTED]"),
    (re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"), "[API_TOKEN_REDACTED]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"), "Bearer [TOKEN_REDACTED]"),
    (re.compile(r"(?i)\b(api[_ -]?key|access[_ -]?token|auth[_ -]?token|password|secret|client[_ -]?secret)\b(\s*[:=]\s*)([\"']?)[^\s,;\"']{4,}\3"), r"\1\2[SECRET_REDACTED]"),
    (re.compile(r"(?im)^(authorization|cookie|set-cookie)\s*:.*$"), r"\1: [CREDENTIALS_REDACTED]"),
    (re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I), "[EMAIL_REDACTED]"),
    (re.compile(r"\b[A-Z]{1,2}[0-9]{6}\([0-9A]\)", re.I), "[HKID_REDACTED]"),
]


def redact(text: str) -> str:
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    if len(text) > MAX_CONTENT:
        text = text[:MAX_CONTENT] + "\n[Content truncated by Themis HAR import]"
    return text


def response_text(entry: dict[str, Any]) -> str:
    content = entry.get("response", {}).get("content", {})
    text = content.get("text", "")
    if content.get("encoding") == "base64" and text:
        text = base64.b64decode(text).decode("utf-8", errors="replace")
    return text


def batched_records(text: str) -> Iterator[list[Any]]:
    """Yield wrb.fr records from Chrome's length-prefixed anti-XSSI response."""
    decoder = json.JSONDecoder()
    for line in text.splitlines():
        start = line.find("[")
        if start < 0:
            continue
        try:
            payload, _ = decoder.raw_decode(line[start:])
        except (ValueError, TypeError):
            continue
        if not isinstance(payload, list):
            continue
        for record in payload:
            if isinstance(record, list) and len(record) >= 3 and record[0] == "wrb.fr":
                yield record


def request_arguments(entry: dict[str, Any]) -> list[Any]:
    post_text = entry.get("request", {}).get("postData", {}).get("text", "")
    freq = parse_qs(post_text).get("f.req", [""])[0]
    if not freq:
        return []
    calls = json.loads(freq)
    arguments = []
    for batch in calls:
        for call in batch:
            if isinstance(call, list) and len(call) >= 2 and isinstance(call[1], str):
                try:
                    arguments.append(json.loads(call[1]))
                except ValueError:
                    pass
    return arguments


def conversation_id(arguments: list[Any], entry: dict[str, Any]) -> str:
    for argument in arguments:
        if isinstance(argument, list) and argument and isinstance(argument[0], str) and re.fullmatch(r"c_[a-f0-9]{8,64}", argument[0]):
            return argument[0]
    query = parse_qs(urlparse(entry.get("request", {}).get("url", "")).query)
    source_path = query.get("source-path", ["/app"])[0]
    match = re.search(r"/app/([a-f0-9]{8,64})", source_path)
    return f"c_{match.group(1)}" if match else "gemini-unknown-session"


def history_messages(data: Any) -> Iterator[tuple[str, str, str]]:
    """Extract only structurally confirmed user turns and model candidates."""
    if not isinstance(data, list):
        return
    # User turn: [["c_…", "r_…"], …, [["prompt", …], …], …]
    if len(data) >= 3 and isinstance(data[0], list) and len(data[0]) >= 2:
        conversation, source = data[0][0], data[0][1]
        parts = data[2]
        if (isinstance(conversation, str) and conversation.startswith("c_")
                and isinstance(source, str) and source.startswith("r_")
                and isinstance(parts, list) and parts and isinstance(parts[0], list)
                and parts[0] and isinstance(parts[0][0], str)):
            yield source, "outbound", parts[0][0]
    # Model candidate: ["rc_…", ["response", …], …]
    if len(data) >= 2 and isinstance(data[0], str) and data[0].startswith("rc_"):
        parts = data[1]
        if isinstance(parts, list) and parts and isinstance(parts[0], str):
            yield data[0], "inbound", parts[0]
    for child in data:
        if isinstance(child, list):
            yield from history_messages(child)


def read_varint(data: bytes, position: int) -> tuple[int, int]:
    value = shift = 0
    while position < len(data) and shift <= 63:
        byte = data[position]
        position += 1
        value |= (byte & 0x7f) << shift
        if byte < 0x80:
            return value, position
        shift += 7
    raise ValueError("invalid protobuf varint")


def process_prompt(entry: dict[str, Any]) -> str:
    form = parse_qs(entry.get("request", {}).get("postData", {}).get("text", ""))
    values = form.get("req1___data__", [])
    if values:
        data = base64.b64decode(values[0])
        # Confirmed envelope: field 2 → field 9 → field 1 (UTF-8 prompt).
        try:
            if data[0] == 0x12:
                _, position = read_varint(data, 1)
                if data[position] == 0x08:
                    _, position = read_varint(data, position + 1)
                if data[position] == 0x4a:
                    _, position = read_varint(data, position + 1)
                if data[position] == 0x0a:
                    length, position = read_varint(data, position + 1)
                    return data[position:position + length].decode("utf-8", errors="replace")
        except (IndexError, ValueError):
            pass
    # req0 carries the same prompt inside a larger envelope. Restrict fallback
    # extraction to readable text; opaque credentials and session tokens are ignored.
    candidates = []
    for value in form.get("req0___data__", []):
        try:
            data = base64.b64decode(value)
        except ValueError:
            continue
        for match in re.finditer(rb"[\x20-\x7e]{2,}", data):
            text = match.group().decode("utf-8", errors="replace")
            if " " in text and not text.startswith(("http", "AAAA")) and len(text) <= MAX_CONTENT:
                candidates.append(text)
    return max(candidates, key=len) if candidates else ""


def protobuf_id(data: bytes, marker: bytes, length: int) -> str:
    position = data.find(marker)
    if position < 0:
        return ""
    start = position + 2  # Include the c_/r_ prefix after the protobuf field key.
    return data[start:start + length].decode("ascii", errors="ignore")


def process_responses(data: bytes) -> Iterator[tuple[str, str, str, str]]:
    session = protobuf_id(data, b"\n\x12c_", 18)
    request_id = protobuf_id(data, b"\x12\x12r_", 18)
    offset = 0
    while True:
        position = data.find(b"\n\x13rc_", offset)
        if position < 0:
            return
        source = data[position + 2:position + 21].decode("ascii", errors="ignore")
        cursor = position + 21
        try:
            if data[cursor] != 0x12:
                offset = position + 3
                continue
            outer_length, cursor = read_varint(data, cursor + 1)
            outer_end = cursor + outer_length
            if data[cursor] != 0x0a:
                offset = position + 3
                continue
            text_length, cursor = read_varint(data, cursor + 1)
            text = data[cursor:cursor + text_length].decode("utf-8", errors="replace")
            if session and source and text and cursor + text_length <= outer_end:
                yield session, request_id, source, text
        except (IndexError, ValueError):
            pass
        offset = position + 3


def process_chunks(text: str) -> Iterator[bytes]:
    decoder = json.JSONDecoder()
    position = 0
    while position < len(text):
        start = text.find("[[", position)
        if start < 0:
            return
        try:
            payload, end = decoder.raw_decode(text[start:])
        except ValueError:
            position = start + 2
            continue
        position = start + end
        for item in payload:
            if not isinstance(item, list) or len(item) < 2 or not isinstance(item[1], list):
                continue
            for value in item[1]:
                if isinstance(value, str) and value not in ("", "noop"):
                    try:
                        yield base64.b64decode(value, validate=True)
                    except ValueError:
                        pass


def iso_time(value: str, elapsed_ms: float = 0) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        parsed = datetime.now(timezone.utc)
    return (parsed + timedelta(milliseconds=max(0, elapsed_ms))).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_event(session: str, source: str, direction: str, text: str, occurred_at: str, endpoint_id: str, evidence: str = "har:hNvQHb") -> dict[str, Any]:
    redacted = redact(text)
    digest = hashlib.sha256(f"{session}\0{source}\0{direction}\0{redacted}".encode()).hexdigest()[:24]
    return {
        "event_id": f"evt-gemini-{digest}",
        "endpoint_id": endpoint_id,
        "occurred_at": occurred_at,
        "decision": {
            "id": source,
            "session_id": session,
            "verdict": "allow",
            "transport": "http",
            "direction": direction,
            "created_at": occurred_at,
            "attribution": {
                "provider": "Gemini",
                "channel": "web_browser",
                "evidence": evidence,
                "confidence": 1.0,
                "shadow_ai": False,
            },
            "findings": [],
            "coverage": {
                "mediated": True,
                "content_inspected": True,
                "note": "Offline HAR history import; redacted before storage",
            },
        },
        "redacted_text": redacted,
    }


def parse_har(path: Path, endpoint_id: str = "HAR-IMPORT") -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        entries = json.load(handle).get("log", {}).get("entries", [])
    events = []
    seen = set()
    pending = {}

    def add(session, source, direction, text, occurred_at, evidence="har:hNvQHb"):
        if not text.strip():
            return
        event = make_event(session, source, direction, text, occurred_at, endpoint_id, evidence)
        if event["event_id"] not in seen:
            seen.add(event["event_id"])
            events.append(event)

    for entry in entries:
        url = entry.get("request", {}).get("url", "")
        parsed_url = urlparse(url)
        query = parse_qs(parsed_url.query)
        started = entry.get("startedDateTime", "")
        elapsed = float(entry.get("time", 0) or 0)
        if "gemini.google.com" in parsed_url.netloc and "hNvQHb" in query.get("rpcids", []):
            arguments = request_arguments(entry)
            session = conversation_id(arguments, entry)
            for record in batched_records(response_text(entry)):
                if record[1] != "hNvQHb" or not isinstance(record[2], str):
                    continue
                try:
                    data = json.loads(record[2])
                except ValueError:
                    continue
                for source, direction, text in history_messages(data):
                    add(session, source, direction, text, iso_time(started, elapsed if direction == "inbound" else 0))
        if parsed_url.hostname != "geminiweb-pa.clients6.google.com" or parsed_url.path != "/v1/processSession":
            continue
        channel = query.get("SID", [""])[0]
        method = entry.get("request", {}).get("method", "").upper()
        if channel and method == "POST":
            prompt = process_prompt(entry)
            if prompt:
                pending[channel] = (prompt, started)
        if channel and method == "GET":
            for data in process_chunks(response_text(entry)):
                for session, request_id, source, text in process_responses(data):
                    if channel in pending:
                        prompt, prompt_time = pending.pop(channel)
                        add(session, request_id or f"process-{channel}", "outbound", prompt, prompt_time, "har:processSession")
                    add(session, source, "inbound", text, iso_time(started, elapsed), "har:processSession")
        if len(events) >= MAX_MESSAGES:
            return events[:MAX_MESSAGES]
    # Preserve a confirmed prompt even when its response stream was aborted.
    for channel, (prompt, started) in pending.items():
        add(f"gemini:{channel}", f"process-{channel}", "outbound", prompt, started, "har:processSession")
    return events[:MAX_MESSAGES]


def chunks(events: list[dict[str, Any]]) -> Iterator[list[dict[str, Any]]]:
    batch = []
    size = 32
    for event in events:
        encoded = len(json.dumps(event, ensure_ascii=False).encode("utf-8")) + 1
        if batch and (len(batch) >= 500 or size + encoded > MAX_REQUEST_BYTES):
            yield batch
            batch, size = [], 32
        batch.append(event)
        size += encoded
    if batch:
        yield batch


def import_events(events: list[dict[str, Any]], management_url: str, token: str) -> tuple[int, int]:
    imported = duplicates = 0
    for batch in chunks(events):
        payload = json.dumps({"messages": batch}, ensure_ascii=False).encode("utf-8")
        req = urlrequest.Request(
            management_url.rstrip("/") + "/api/conversations/import",
            data=payload,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            method="POST",
        )
        with urlrequest.urlopen(req, timeout=30) as response:
            result = json.load(response)
        imported += result.get("imported", 0)
        duplicates += result.get("duplicates", 0)
    return imported, duplicates


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("har", type=Path)
    parser.add_argument("--endpoint-id", default=os.environ.get("COMPUTERNAME", "HAR-IMPORT"))
    parser.add_argument("--output", type=Path, help="Write redacted events to this JSON file")
    parser.add_argument("--management-url", help="Optional Themis Management base URL")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", args.endpoint_id):
        parser.error("endpoint ID must contain only letters, numbers, dots, underscores, or hyphens")
    events = parse_har(args.har, args.endpoint_id)
    sessions = {event["decision"]["session_id"] for event in events}
    if args.output:
        args.output.write_text(json.dumps({"messages": events}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Extracted {len(events)} redacted messages in {len(sessions)} conversation(s).")
    if args.management_url:
        if not events:
            print("No confirmed chat messages found; nothing imported.")
            return 2
        token = os.environ.get("THEMIS_MANAGEMENT_TOKEN", "")
        if not token:
            parser.error("THEMIS_MANAGEMENT_TOKEN is required for import")
        imported, duplicates = import_events(events, args.management_url, token)
        print(f"Management import complete: {imported} new, {duplicates} duplicate(s).")
    elif not events:
        print("No confirmed hNvQHb chat messages found; sidebar titles were not imported as messages.")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
