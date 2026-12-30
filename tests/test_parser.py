import base64
import unittest

from intel.parser import parse_event, parse_events
from storage.event_recorder import create_event, validate_event


class EventParserTests(unittest.TestCase):
    def test_unversioned_legacy_event_uses_safe_defaults(self):
        # Older sample events lack timestamps and payload fields; none are invented.
        raw = {
            "source_ip": "192.0.2.10",
            "source_port": 43210,
            "destination_port": 2222,
            "protocol": "TCP",
            "event_type": "connection_accepted",
        }
        parsed = parse_event(raw)
        self.assertEqual(parsed["schema_version"], 0)
        self.assertIsNone(parsed["timestamp"])
        self.assertIsNone(parsed["byte_count"])
        self.assertIsNone(parsed["payload_base64"])
        self.assertIn("missing_timestamp", parsed["warnings"])
        self.assertIs(parsed["raw_event"], raw)

    def test_version_one_event_keeps_payload_and_passes_recorder_validation(self):
        # New events carry an explicit version and a byte-for-byte reversible payload.
        payload = b'\x00\n"binary\xff'
        event = create_event(("192.0.2.10", 43210), 2222, "payload_received")
        event.update(
            byte_count=len(payload),
            payload_base64=base64.b64encode(payload).decode("ascii"),
            capture_stop_reason="peer_closed",
            payload_truncated=False,
        )
        self.assertTrue(validate_event(event))
        parsed = parse_event(event)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["byte_count"], len(payload))
        self.assertEqual(
            base64.b64decode(parsed["payload_base64"]),
            payload,
        )
        self.assertEqual(parsed["warnings"], [])

    def test_recorder_rejects_unversioned_event(self):
        # New records cannot be saved unless they explicitly use schema version one.
        event = create_event(("192.0.2.10", 43210), 2222, "scan_only")
        event.update(
            byte_count=0,
            payload_base64="",
            capture_stop_reason="idle_timeout",
            payload_truncated=False,
        )
        event.pop("schema_version")
        self.assertFalse(validate_event(event))

    def test_bad_record_does_not_stop_batch(self):
        # A non-object entry is flagged while later valid entries are still parsed.
        parsed = parse_events([None, {"source_ip": "192.0.2.11"}])
        self.assertEqual(len(parsed), 2)
        self.assertIn("event_not_object", parsed[0]["warnings"])
        self.assertIsNone(parsed[1]["source_port"])
        self.assertIn("missing_source_port", parsed[1]["warnings"])

    def test_unsupported_version_is_preserved_and_flagged(self):
        # Unknown versions stay visible, but are never silently called version one.
        parsed = parse_event({"schema_version": 99, "source_ip": "bad"})
        self.assertEqual(parsed["schema_version"], 99)
        self.assertIn("unsupported_schema_version", parsed["warnings"])
        self.assertIsNone(parsed["source_ip"])


if __name__ == "__main__":
    unittest.main()
