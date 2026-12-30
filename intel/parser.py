import argparse
import base64
import binascii
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path


SUPPORTED_SCHEMA_VERSIONS = {0, 1}


def _valid_port(value):
    # A port must be a real integer in the TCP/UDP port range, not a boolean.
    return type(value) is int and 1 <= value <= 65535


def _valid_timestamp(value):
    # Accept standard ISO timestamps, including the UTC timestamps the listener writes.
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False
    return True


def _is_publicly_routable(address):
    # Python marks multicast as global in some ranges, but it is not a public host.
    return address.is_global and not address.is_multicast


def parse_event(raw_event):
    """Normalize one raw event while keeping its original contents unchanged."""
    warnings = []
    if not isinstance(raw_event, dict):
        return {
            "schema_version": None,
            "event_id": None,
            "source_ip": None,
            "source_port": None,
            "destination_port": None,
            "timestamp": None,
            "protocol": None,
            "event_type": None,
            "byte_count": None,
            "payload_base64": None,
            "capture_stop_reason": None,
            "payload_truncated": None,
            "payload_status": "unavailable",
            "warnings": ["event_not_object"],
            "raw_event": raw_event,
        }

    # Older records have no version label; treat only those records as version zero.
    if "schema_version" not in raw_event:
        schema_version = 0
        warnings.append("schema_version_missing_assumed_v0")
    else:
        schema_version = raw_event["schema_version"]
        if type(schema_version) is not int:
            warnings.append("invalid_schema_version")
            schema_version = None
        elif schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            warnings.append("unsupported_schema_version")

    # Keep good values, but use None and a warning rather than guessing when a value fails.
    event_id = raw_event.get("event_id")
    if not isinstance(event_id, str) or not event_id.strip():
        event_id = None
        warnings.append(
            "missing_event_id" if "event_id" not in raw_event
            else "invalid_event_id"
        )

    source_ip = raw_event.get("source_ip")
    try:
        if not isinstance(source_ip, str):
            raise ValueError
        ipaddress.ip_address(source_ip)
    except ValueError:
        source_ip = None
        warnings.append(
            "missing_source_ip" if "source_ip" not in raw_event
            else "invalid_source_ip"
        )

    source_port = raw_event.get("source_port")
    if not _valid_port(source_port):
        source_port = None
        warnings.append(
            "missing_source_port" if "source_port" not in raw_event
            else "invalid_source_port"
        )

    destination_port = raw_event.get("destination_port")
    if not _valid_port(destination_port):
        destination_port = None
        warnings.append(
            "missing_destination_port" if "destination_port" not in raw_event
            else "invalid_destination_port"
        )

    timestamp = raw_event.get("timestamp")
    if not _valid_timestamp(timestamp):
        timestamp = None
        warnings.append(
            "missing_timestamp" if "timestamp" not in raw_event
            else "invalid_timestamp"
        )

    # Text labels are only accepted as non-empty strings.
    text_fields = {}
    for field in ("protocol", "event_type"):
        value = raw_event.get(field)
        if not isinstance(value, str) or not value.strip():
            value = None
            warnings.append(
                f"missing_{field}" if field not in raw_event
                else f"invalid_{field}"
            )
        text_fields[field] = value

    # Old records may not have payload metadata, so missing values remain unavailable.
    byte_count = raw_event.get("byte_count")
    if type(byte_count) is not int or byte_count < 0:
        byte_count = None
        warnings.append(
            "missing_byte_count" if "byte_count" not in raw_event
            else "invalid_byte_count"
        )

    payload_base64 = raw_event.get("payload_base64")
    if not isinstance(payload_base64, str):
        payload_base64 = None
        payload_status = "unavailable"
        warnings.append(
            "missing_payload_base64" if "payload_base64" not in raw_event
            else "invalid_payload_base64"
        )
    else:
        try:
            decoded_payload = base64.b64decode(payload_base64, validate=True)
        except (binascii.Error, ValueError):
            payload_base64 = None
            payload_status = "unavailable"
            warnings.append("invalid_payload_base64")
        else:
            payload_status = "empty" if not decoded_payload else "available"
            if byte_count is not None and len(decoded_payload) != byte_count:
                warnings.append("payload_byte_count_mismatch")

    capture_stop_reason = raw_event.get("capture_stop_reason")
    if not isinstance(capture_stop_reason, str) or not capture_stop_reason:
        capture_stop_reason = None
        warnings.append(
            "missing_capture_stop_reason"
            if "capture_stop_reason" not in raw_event
            else "invalid_capture_stop_reason"
        )

    payload_truncated = raw_event.get("payload_truncated")
    if not isinstance(payload_truncated, bool):
        payload_truncated = None
        warnings.append(
            "missing_payload_truncated"
            if "payload_truncated" not in raw_event
            else "invalid_payload_truncated"
        )

    return {
        "schema_version": schema_version,
        "event_id": event_id,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "timestamp": timestamp,
        "protocol": text_fields["protocol"],
        "event_type": text_fields["event_type"],
        "byte_count": byte_count,
        "payload_base64": payload_base64,
        "capture_stop_reason": capture_stop_reason,
        "payload_truncated": payload_truncated,
        "payload_status": payload_status,
        "warnings": warnings,
        "raw_event": raw_event,
    }


def parse_events(raw_events):
    """Normalize every item without letting one odd record stop the batch."""
    return [parse_event(raw_event) for raw_event in raw_events]


def load_events(path):
    """Read an event array from JSON and report a clear error for the wrong shape."""
    with Path(path).open(encoding="utf-8") as event_file:
        raw_events = json.load(event_file)
    if not isinstance(raw_events, list):
        raise ValueError("The events file must contain a JSON list.")
    return parse_events(raw_events)


def write_normalized_events(events, path):
    """Write parser output separately and refuse to replace the raw source file."""
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as output_file:
        json.dump(events, output_file, indent=2)
        output_file.write("\n")
    return output_path


def normalize_file(input_path, output_path):
    """Parse one raw file and save its normalized records to a different file."""
    raw_path = Path(input_path).resolve()
    normalized_path = Path(output_path).resolve()
    if raw_path == normalized_path:
        raise ValueError("Input and output paths must be different.")

    events = load_events(raw_path)
    write_normalized_events(events, normalized_path)
    return events


def summarize_events(events):
    """Return small counts for a quick check without printing captured payloads."""
    versions = Counter(str(event["schema_version"]) for event in events)
    warnings = Counter(
        warning for event in events for warning in event["warnings"]
    )
    return {
        "event_count": len(events),
        "events_by_schema_version": dict(sorted(versions.items())),
        "warning_counts": dict(sorted(warnings.items())),
    }


def group_events_by_source_ip(events):
    """Count events by canonical IP and return public IPs for later enrichment."""
    groups = {}
    events_without_valid_ip = 0

    for event in events:
        raw_ip = event.get("source_ip")
        try:
            address = ipaddress.ip_address(raw_ip)
        except (ValueError, TypeError):
            events_without_valid_ip += 1
            continue

        # Equivalent IP spellings share one group, just like normalized filing labels.
        source_ip = address.compressed
        group = groups.setdefault(
            source_ip,
            {
                "source_ip": source_ip,
                "total_hits": 0,
                "scan_only_hits": 0,
                "payload_received_hits": 0,
                "other_event_hits": 0,
                "first_seen": None,
                "last_seen": None,
                "is_publicly_routable": _is_publicly_routable(address),
                "_timestamp_values": [],
            },
        )
        group["total_hits"] += 1

        event_type = event.get("event_type")
        if event_type == "scan_only":
            group["scan_only_hits"] += 1
        elif event_type == "payload_received":
            group["payload_received_hits"] += 1
        else:
            # Unknown and legacy labels stay separate from confirmed scan-only hits.
            group["other_event_hits"] += 1

        timestamp = event.get("timestamp")
        if _valid_timestamp(timestamp):
            parsed_timestamp = datetime.fromisoformat(timestamp)
            if parsed_timestamp.tzinfo is not None:
                # Convert to UTC so timestamps with different offsets compare correctly.
                group["_timestamp_values"].append(
                    parsed_timestamp.astimezone(timezone.utc)
                )

    # Keep output stable and remove temporary timestamp comparison values.
    result = []
    for source_ip in sorted(
        groups,
        key=lambda value: (
            ipaddress.ip_address(value).version,
            int(ipaddress.ip_address(value)),
        ),
    ):
        group = groups[source_ip]
        timestamps = group.pop("_timestamp_values")
        if timestamps:
            group["first_seen"] = min(timestamps).isoformat()
            group["last_seen"] = max(timestamps).isoformat()
        result.append(group)

    return {
        "groups": result,
        "unique_public_ips": [
            group["source_ip"]
            for group in result
            if group["is_publicly_routable"]
        ],
        "events_without_valid_ip": events_without_valid_ip,
    }


def main():
    # Keep normalized output separate so the raw event file remains untouched.
    argument_parser = argparse.ArgumentParser(
        description="Normalize stored honeypot events into a separate JSON file."
    )
    argument_parser.add_argument(
        "events_file",
        nargs="?",
        default="storage/events.json",
        help="Path to the JSON event list (default: storage/events.json).",
    )
    argument_parser.add_argument(
        "--output",
        default="storage/normalized_events.json",
        help="Path for normalized output (default: storage/normalized_events.json).",
    )
    argument_parser.add_argument(
        "--group-by-source-ip",
        action="store_true",
        help="Include per-IP counts and a deduplicated public-IP list.",
    )
    args = argument_parser.parse_args()
    events = normalize_file(args.events_file, args.output)
    summary = summarize_events(events)
    if args.group_by_source_ip:
        summary["source_ip_grouping"] = group_events_by_source_ip(events)
    print(json.dumps(summary, indent=2))
    print(f"Normalized events written to {Path(args.output)}")


if __name__ == "__main__":
    main()
