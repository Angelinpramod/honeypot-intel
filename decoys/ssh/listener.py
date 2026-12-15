import base64
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from storage.event_recorder import create_event, save_event


HOST = "127.0.0.1"
PORT = 2222
MAX_CAPTURE_BYTES = 16 * 1024
IDLE_TIMEOUT_SECONDS = 1
TOTAL_READ_SECONDS = 5
SSH_BANNER = b"SSH-2.0-HoneypotIntel_0.1\r\n"


def handle_session(conn, addr, event):
    with conn:
        payload = bytearray()
        stop_reason = "peer_closed"
        capture_deadline = time.monotonic() + TOTAL_READ_SECONDS

        # Greet the visitor first, like a real SSH server does.
        try:
            conn.sendall(SSH_BANNER)
        except OSError as error:
            print(f"Could not send SSH banner to {addr}: {error}")
            stop_reason = "response_failed"
        else:
            # Read small pieces until the visitor pauses, disconnects, or hits a limit.
            while len(payload) < MAX_CAPTURE_BYTES:
                remaining = capture_deadline - time.monotonic()
                if remaining <= 0:
                    stop_reason = "total_timeout"
                    break

                conn.settimeout(min(IDLE_TIMEOUT_SECONDS, remaining))
                try:
                    chunk = conn.recv(min(4096, MAX_CAPTURE_BYTES - len(payload)))
                except socket.timeout:
                    stop_reason = (
                        "total_timeout"
                        if time.monotonic() >= capture_deadline
                        else "idle_timeout"
                    )
                    break
                except OSError as error:
                    print(f"Could not read from {addr}: {error}")
                    stop_reason = "connection_error"
                    break

                if not chunk:
                    stop_reason = "peer_closed"
                    break
                payload.extend(chunk)
            else:
                # Hitting the cap means more bytes might have been left unread.
                stop_reason = "byte_limit"

        # Keep the original bytes intact by storing their Base64 text in the event.
        event.update(
            event_type="payload_received" if payload else "scan_only",
            byte_count=len(payload),
            payload_base64=base64.b64encode(payload).decode("ascii"),
            capture_stop_reason=stop_reason,
            payload_truncated=stop_reason == "byte_limit",
        )

        # Report storage problems instead of silently losing a captured connection.
        try:
            if not save_event(event):
                print(f"Event was rejected for connection from {addr}")
        except (OSError, ValueError) as error:
            print(f"Could not save event for connection from {addr}: {error}")


def run_listener():
    # Bind only to this computer and use port 2222, which needs no administrator access.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen()

        print(f"SSH decoy listening on {HOST}:{PORT}")
        with ThreadPoolExecutor(max_workers=5) as pool:
            while True:
                conn, addr = server.accept()
                # Create the event at acceptance time so its timestamp marks arrival.
                event = create_event(addr, PORT, "scan_only")
                pool.submit(handle_session, conn, addr, event)


if __name__ == "__main__":
    try:
        run_listener()
    except KeyboardInterrupt:
        print("\nSSH decoy stopped.")
