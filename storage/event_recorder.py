
import base64
import binascii
import json
import os
import uuid
import ipaddress
import threading
from datetime import datetime, timezone

_write_lock = threading.Lock()
EVENTS_FILE = os.path.join(os.path.dirname(__file__), "events.json")


def create_event(addr, destination_port, event_type, **extra):
    event = {
        "schema_version": 1,
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": addr[0],
        "source_port": addr[1],
        "destination_port": destination_port,
        "protocol": "TCP",
        "event_type": event_type
    }

    event.update(extra)
    return event


def validate_event(event):
    required = {
        "schema_version", "event_id", "source_ip", "source_port",
        "destination_port", "protocol", "event_type",
        "timestamp", "byte_count", "payload_base64",
        "capture_stop_reason", "payload_truncated"
    }

    if not required.issubset(event):
        return False

    if type(event["schema_version"]) is not int or event["schema_version"] != 1:
        return False

    if not isinstance(event["event_id"], str) or not event["event_id"]:
        return False

    if not isinstance(event["timestamp"], str):
        return False
    try:
        datetime.fromisoformat(event["timestamp"])
    except ValueError:
        return False

    if not isinstance(event["source_ip"], str):
        return False
    try:
        ipaddress.ip_address(event["source_ip"])
    except ValueError:
        return False

    for field in ("source_port", "destination_port"):
        if (
            type(event[field]) is not int
            or not 1 <= event[field] <= 65535
        ):
            return False

    if event["protocol"] != "TCP":
        return False

    if (
        type(event["byte_count"]) is not int
        or event["byte_count"] < 0
        or not isinstance(event["payload_truncated"], bool)
        or not isinstance(event["capture_stop_reason"], str)
        or not isinstance(event["event_type"], str)
        or not isinstance(event["payload_base64"], str)
    ):
        return False

    try:
        payload = base64.b64decode(event["payload_base64"], validate=True)
    except (binascii.Error, TypeError, ValueError):
        return False

    valid_stop_reasons = {
        "peer_closed", "idle_timeout", "total_timeout",
        "byte_limit", "response_failed", "connection_error"
    }
    return (
        len(payload) == event["byte_count"]
        and event["capture_stop_reason"] in valid_stop_reasons
        and event["event_type"] in {"scan_only", "payload_received"}
        and (event["event_type"] == "payload_received") == (event["byte_count"] > 0)
        and event["payload_truncated"] == (
            event["capture_stop_reason"] == "byte_limit"
        )
    )


def save_event(event):
    if not validate_event(event):
        print("Invalid event rejected!")
        return False

    with _write_lock:
        if os.path.exists(EVENTS_FILE):
            with open(EVENTS_FILE, "r") as file:
                events = json.load(file)
        else:
            events = []

        events.append(event)

        with open(EVENTS_FILE, "w") as file:
            json.dump(events, file, indent=4)

    return True
