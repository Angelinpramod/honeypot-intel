import base64
import json
from pathlib import Path
import tempfile
import unittest

from intel.parser import (
    group_events_by_source_ip,
    normalize_file,
    parse_event,
    parse_events,
)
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

    def test_normalize_file_writes_separate_output_and_preserves_input(self):
        # The cleaned copy can be inspected without changing raw forensic evidence.
        with tempfile.TemporaryDirectory() as temp_dir:
            raw_path = Path(temp_dir) / "events.json"
            output_path = Path(temp_dir) / "normalized_events.json"
            raw_content = '[{"source_ip": "192.0.2.12"}]\n'
            raw_path.write_text(raw_content, encoding="utf-8")

            events = normalize_file(raw_path, output_path)

            self.assertEqual(raw_path.read_text(encoding="utf-8"), raw_content)
            self.assertEqual(json.loads(output_path.read_text()), events)

    def test_normalize_file_refuses_to_overwrite_input(self):
        # A mistaken same-path choice must never replace the original event file.
        with tempfile.TemporaryDirectory() as temp_dir:
            raw_path = Path(temp_dir) / "events.json"
            raw_content = "[]"
            raw_path.write_text(raw_content, encoding="utf-8")
            with self.assertRaises(ValueError):
                normalize_file(raw_path, raw_path)
            self.assertEqual(raw_path.read_text(encoding="utf-8"), raw_content)

    def test_group_events_canonicalizes_ip_and_counts_event_types(self):
        # Old event names remain "other"; only explicit Phase 1 tags get their own counts.
        events = [
            {
                "source_ip": "2001:4860:4860:0000:0000:0000:0000:8888",
                "event_type": "scan_only",
                "timestamp": "2026-01-02T10:00:00+02:00",
            },
            {
                "source_ip": "2001:4860:4860::8888",
                "event_type": "payload_received",
                "timestamp": "2026-01-02T09:30:00+00:00",
            },
            {
                "source_ip": "2001:4860:4860::8888",
                "event_type": "connection_accepted",
                "timestamp": None,
            },
            {"source_ip": "192.0.2.1", "event_type": "connection_accepted"},
            {"source_ip": None, "event_type": "scan_only"},
        ]

        result = group_events_by_source_ip(events)

        self.assertEqual(len(result["groups"]), 2)
        groups_by_ip = {
            group["source_ip"]: group for group in result["groups"]
        }
        public_group = groups_by_ip["2001:4860:4860::8888"]
        private_group = groups_by_ip["192.0.2.1"]
        self.assertEqual(public_group["source_ip"], "2001:4860:4860::8888")
        self.assertEqual(public_group["total_hits"], 3)
        self.assertEqual(public_group["scan_only_hits"], 1)
        self.assertEqual(public_group["payload_received_hits"], 1)
        self.assertEqual(public_group["other_event_hits"], 1)
        self.assertTrue(public_group["is_publicly_routable"])
        self.assertEqual(
            public_group["first_seen"],
            "2026-01-02T08:00:00+00:00",
        )
        self.assertEqual(
            public_group["last_seen"],
            "2026-01-02T09:30:00+00:00",
        )
        self.assertEqual(private_group["first_seen"], None)
        self.assertEqual(private_group["last_seen"], None)
        self.assertFalse(private_group["is_publicly_routable"])
        self.assertEqual(result["unique_public_ips"], ["2001:4860:4860::8888"])
        self.assertEqual(result["events_without_valid_ip"], 1)

    def test_group_events_excludes_non_public_address_ranges(self):
        # The enrichment list must not include local, reserved, test, or multicast IPs.
        non_public_ips = [
            "127.0.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "fe80::1",
            "2001:db8::1",
            "ff02::1",
        ]
        events = [
            {"source_ip": address, "event_type": "connection_accepted"}
            for address in non_public_ips
        ]
        events.append(
            {
                "source_ip": "2606:4700:4700::1111",
                "event_type": "payload_received",
            }
        )

        result = group_events_by_source_ip(events)
        group_flags = {
            group["source_ip"]: group["is_publicly_routable"]
            for group in result["groups"]
        }

        self.assertTrue(group_flags["2606:4700:4700::1111"])
        for address in non_public_ips:
            self.assertFalse(group_flags[address])
            self.assertNotIn(address, result["unique_public_ips"])
        self.assertEqual(
            result["unique_public_ips"],
            ["2606:4700:4700::1111"],
        )


if __name__ == "__main__":
    unittest.main()
