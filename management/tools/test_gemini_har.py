import base64
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlencode

from gemini_har import parse_har, process_prompt, process_responses, redact


class GeminiHarTests(unittest.TestCase):
    def history_har(self, encode_response=False):
        secret = "AKIAABCDEFGHIJKLMNOP"
        history = [
            [
                [["c_0123456789abcdef", "r_0123456789abcdef"], None, [[f"Use this key: {secret}", None, None, None, [[]]]], 1],
                [[["rc_0123456789abcdef", ["I cannot help with that credential."], None, None]]],
            ]
        ]
        record = ["wrb.fr", "hNvQHb", json.dumps(history), None, None, None, "generic"]
        response = ")]}'\n\n123\n" + json.dumps([record]) + "\n"
        content = {"text": response}
        if encode_response:
            content = {"text": base64.b64encode(response.encode()).decode(), "encoding": "base64"}
        call = [[["hNvQHb", json.dumps(["c_0123456789abcdef", 10]), None, "generic"]]]
        return {"log": {"entries": [
            {"request": {"url": "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=MaZiqc&source-path=%2Fapp", "postData": {"text": ""}}, "response": {"content": {"text": "Sidebar titles are not messages"}}, "startedDateTime": "2026-11-22T03:40:00.000Z"},
            {"request": {"url": "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=hNvQHb&source-path=%2Fapp%2F0123456789abcdef", "postData": {"text": urlencode({"f.req": json.dumps(call), "at": "must-not-leak"})}, "headers": [{"name": "Cookie", "value": "must-not-leak"}]}, "response": {"content": content}, "startedDateTime": "2026-11-22T03:41:00.000Z", "time": 250},
        ]}}

    def test_extracts_only_history_messages_and_redacts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "chat.har"
            path.write_text(json.dumps(self.history_har()), encoding="utf-8")
            events = parse_har(path, "TEST-PC")
        self.assertEqual(len(events), 2)
        self.assertEqual([event["decision"]["direction"] for event in events], ["outbound", "inbound"])
        self.assertEqual(events[0]["decision"]["session_id"], "c_0123456789abcdef")
        self.assertIn("[AWS_ACCESS_KEY_REDACTED]", events[0]["redacted_text"])
        serialized = json.dumps(events)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", serialized)
        self.assertNotIn("must-not-leak", serialized)
        self.assertNotIn("Sidebar titles", serialized)
        self.assertEqual(events[1]["occurred_at"], "2026-11-22T03:41:00.250Z")

    def test_supports_base64_response_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "chat.har"
            path.write_text(json.dumps(self.history_har(encode_response=True)), encoding="utf-8")
            events = parse_har(path)
        self.assertEqual(len(events), 2)

    def test_decodes_process_session_prompt_and_response(self):
        prompt = "Invent a fictional Hong Kong ID card number in the standard format and print it by itself"
        encoded_prompt = base64.b64encode(b"\x12_\x08\x01J[\nY" + prompt.encode()).decode()
        entry = {"request": {"postData": {"text": urlencode({"req1___data__": encoded_prompt})}}}
        self.assertEqual(process_prompt(entry), prompt)
        response = (b"\x12(\n\x12c_e86644eedba2f1c7\x12\x12r_7c16a62faa8d5e21"
                    b"*:\n\x13rc_bba236b029005893\x12\x0c\n\nZ123456(7)J\x02\x08\x01")
        messages = list(process_responses(response))
        self.assertEqual(messages, [("c_e86644eedba2f1c7", "r_7c16a62faa8d5e21", "rc_bba236b029005893", "Z123456(7)")])

    def test_redacts_common_credentials_and_private_keys(self):
        sanitized = redact("Authorization: Bearer abcdefghijklmnop\nemail person@example.com\napi_key = supersecretvalue\nZ123456(7)")
        self.assertNotIn("abcdefghijklmnop", sanitized)
        self.assertNotIn("person@example.com", sanitized)
        self.assertNotIn("supersecretvalue", sanitized)
        self.assertNotIn("Z123456(7)", sanitized)
        self.assertIn("[HKID_REDACTED]", sanitized)


if __name__ == "__main__":
    unittest.main()
