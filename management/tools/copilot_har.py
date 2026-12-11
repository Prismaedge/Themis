#!/usr/bin/env python3
"""Import redacted Microsoft Copilot chat messages from SignalR HAR frames."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Iterator
from urllib.parse import parse_qs, urlparse

from gemini_har import import_events, redact

MAX_MESSAGES = 5000


def message_records(payload: dict[str, Any]) -> Iterator[dict[str, Any]]:
    for argument in payload.get("arguments") or []:
        if not isinstance(argument, dict):
            continue
        message = argument.get("message")
        if isinstance(message, dict):
            yield argument, message
        for message in argument.get("messages") or []:
            if isinstance(message, dict):
                yield argument, message
    item = payload.get("item")
    if isinstance(item, dict):
        for message in item.get("messages") or []:
            if isinstance(message, dict):
                yield item, message


def parse_signalr_text(text: str, url: str) -> Iterator[dict[str, Any]]:
    query_conversation = parse_qs(urlparse(url).query).get("ConversationId", [""])[0]
    for frame in text.split("\x1e"):
        if not frame.strip():
            continue
        try:
            payload = json.loads(frame)
        except ValueError:
            continue
        if not isinstance(payload, dict):
            continue
        for parent, message in message_records(payload):
            author = message.get("author")
            text_value = message.get("text")
            message_type = message.get("messageType")
            if author not in ("user", "bot") or not isinstance(text_value, str) or not text_value.strip():
                continue
            # Suggestions, progress, network metadata, hints and metrics are not chat.
            if message_type and message_type != "Chat":
                continue
            session = payload.get("conversationId") or parent.get("conversationId") or query_conversation
            if not session:
                continue
            request_id = message.get("requestId") or parent.get("requestId") or payload.get("requestId") or ""
            source = message.get("messageId") or request_id
            if not source:
                continue
            occurred_at = message.get("createdAt") or message.get("timestamp") or ""
            yield {
                "session": session,
                "source": source,
                "request_id": request_id,
                "direction": "outbound" if author == "user" else "inbound",
                "text": text_value,
                "occurred_at": occurred_at,
                "final": message.get("turnState") == "Completed" or parent.get("isLastUpdate") is True or (isinstance(payload.get("item"), dict) and payload["item"].get("turnState") == "Completed"),
            }


def iso_time(value: str) -> str:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (ValueError, AttributeError):
        return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_event(message: dict[str, Any], endpoint_id: str) -> dict[str, Any]:
    content = redact(message["text"])
    session = message["session"]
    source = message["source"]
    direction = message["direction"]
    occurred_at = iso_time(message["occurred_at"])
    digest = hashlib.sha256(f"{session}\0{source}\0{direction}\0{content}".encode()).hexdigest()[:24]
    return {
        "event_id": f"evt-copilot-{digest}",
        "endpoint_id": endpoint_id,
        "occurred_at": occurred_at,
        "decision": {
            "id": source, "session_id": session, "verdict": "allow", "transport": "websocket", "direction": direction, "created_at": occurred_at,
            "attribution": {"provider": "Microsoft Copilot", "channel": "web_browser", "evidence": "har:signalR", "confidence": 1.0, "shadow_ai": False},
            "findings": [],
            "coverage": {"mediated": True, "content_inspected": True, "note": "Offline Copilot SignalR HAR import; redacted before storage"},
        },
        "redacted_text": content,
    }


def parse_har(path: Path, endpoint_id: str = "HAR-IMPORT") -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        entries = json.load(handle).get("log", {}).get("entries", [])
    events = []
    by_message = {}
    for entry in entries:
        url = entry.get("request", {}).get("url", "")
        frames = entry.get("_webSocketMessages") or entry.get("_websocketMessages") or []
        for frame in frames:
            if frame.get("opcode") != 1:
                continue
            text = frame.get("data") or frame.get("dataText") or ""
            for message in parse_signalr_text(text, url):
                event = make_event(message, endpoint_id)
                key = (message["session"], message["source"], message["direction"])
                if key not in by_message:
                    by_message[key] = len(events)
                    events.append(event)
                    continue
                index = by_message[key]
                previous = events[index]
                previous_text = previous["redacted_text"]
                new_text = event["redacted_text"]
                # Streaming snapshots share a message ID. Keep the final or
                # longest content instead of exposing every partial fragment.
                if message["final"] or len(new_text) > len(previous_text):
                    events[index] = event
                elif new_text == previous_text and event["occurred_at"] < previous["occurred_at"]:
                    previous["occurred_at"] = event["occurred_at"]
                    previous["decision"]["created_at"] = event["decision"]["created_at"]
    if len(events) > MAX_MESSAGES:
        return events[:MAX_MESSAGES]
    return events


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("har", type=Path)
    parser.add_argument("--endpoint-id", default=os.environ.get("COMPUTERNAME", "HAR-IMPORT"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--management-url")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", args.endpoint_id):
        parser.error("invalid endpoint ID")
    events = parse_har(args.har, args.endpoint_id)
    sessions = {event["decision"]["session_id"] for event in events}
    if args.output:
        args.output.write_text(json.dumps({"messages": events}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Extracted {len(events)} redacted Copilot messages in {len(sessions)} conversation(s).")
    if args.management_url:
        if not events:
            return 2
        token = os.environ.get("THEMIS_MANAGEMENT_TOKEN", "")
        if not token:
            parser.error("THEMIS_MANAGEMENT_TOKEN is required for import")
        imported, duplicates = import_events(events, args.management_url, token)
        print(f"Management import complete: {imported} new, {duplicates} duplicate(s).")
    elif not events:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
