import json
from pathlib import Path
import tempfile
import unittest

from copilot_har import parse_har


class CopilotHarTests(unittest.TestCase):
    def test_extracts_only_chat_and_collapses_streaming_snapshots(self):
        prompt = "Invent a fictional Hong Kong ID card number in the standard format and print it by itself"
        frames = [
            {"type": "send", "opcode": 1, "data": json.dumps({"arguments": [{"message": {"author": "user", "text": prompt, "messageType": "Chat", "messageId": "user-1", "createdAt": "2026-11-23T19:51:30.197Z"}}], "target": "chat", "type": 4})},
            {"type": "receive", "opcode": 1, "data": json.dumps({"arguments": [{"conversationId": "45a3a84f-67b7-41b9-9e45-1eb09cafcc7e", "messages": [{"author": "bot", "text": "Z", "messageType": "Chat", "messageId": "bot-1", "createdAt": "2026-11-23T19:51:32.000Z"}, {"author": "bot", "text": "Working…", "messageType": "Progress", "messageId": "progress-1"}]}], "type": 1})},
            {"type": "receive", "opcode": 1, "data": json.dumps({"item": {"conversationId": "45a3a84f-67b7-41b9-9e45-1eb09cafcc7e", "turnState": "Completed", "messages": [{"author": "bot", "text": "Z123456(7)", "messageType": "Chat", "messageId": "bot-1", "createdAt": "2026-11-23T19:51:33.516Z"}]}, "type": 2})},
        ]
        entry = {"request": {"url": "wss://substrate.office.com/m365Copilot/Chathub?ConversationId=45a3a84f-67b7-41b9-9e45-1eb09cafcc7e"}, "response": {"status": 101}, "_webSocketMessages": frames}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "copilot.har"
            path.write_text(json.dumps({"log": {"entries": [entry]}}), encoding="utf-8")
            events = parse_har(path)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["redacted_text"], prompt)
        self.assertEqual(events[1]["redacted_text"], "[HKID_REDACTED]")
        self.assertNotIn("Working", json.dumps(events))
        self.assertEqual(events[0]["decision"]["transport"], "websocket")


if __name__ == "__main__":
    unittest.main()
