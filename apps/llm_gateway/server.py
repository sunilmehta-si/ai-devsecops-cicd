"""Minimal OpenAI-style chat gateway with bearer auth, backed by a deterministic mock model."""
from __future__ import annotations

import hmac
import io
import json
import os
import re
import signal
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from apps.llm_gateway.guard import ValidationError, redact_output, validate_chat_request

MAX_BODY_BYTES = 64 * 1024
# A client gets this long, in seconds, to send its whole request. Without it a client that sends headers and then
# nothing, or a byte every few seconds, holds a thread forever, and enough of them exhaust the server.
READ_TIMEOUT_SECONDS = 10.0
# After a refusal sent with the body unread, this much of what the client still sends is read and dropped.
MAX_DISCARD_BYTES = 1024 * 1024


class RequestReader(io.RawIOBase):
    """Reads one connection's request, all of it within `seconds` of the start. A socket's own timeout is per read,
    so each byte a slow client sends would start it again."""

    def __init__(self, connection: socket.socket, seconds: float) -> None:
        self.connection, self.seconds = connection, seconds
        self.deadline = time.monotonic() + seconds

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the request took too long to arrive")
        self.connection.settimeout(left)
        try:
            return self.connection.recv_into(buffer)
        finally:
            self.connection.settimeout(self.seconds)  # what is written next, the answer, gets the full time


def mock_model(messages: list[dict[str, str]]) -> str:
    last_user = next((m["content"] for m in reversed(messages) if m["role"] == "user"), "")
    return f"Mock model reply to: {last_user[:200]}"


def make_handler(api_key: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "gateway"
        timeout = READ_TIMEOUT_SECONDS
        sys_version = ""

        def setup(self) -> None:
            super().setup()
            self.rfile.close()
            self.rfile = io.BufferedReader(RequestReader(self.connection, self.timeout))

        def _send(self, status: int, body: dict, headers: dict[str, str] | None = None) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _refuse(self, status: int, body: dict, headers: dict[str, str] | None = None) -> None:
            """Answers a request whose body has not been read. A socket closed with bytes unread resets the
            connection, and the client gets the reset in place of the answer: a wrong key sent with a 60 KB prompt
            saw a broken connection, not a 401. So after the answer this end stops sending, and what the client
            sends is read and dropped until it closes, up to MAX_DISCARD_BYTES and the time a request is given."""
            self._send(status, body, headers)
            try:
                self.connection.shutdown(socket.SHUT_WR)
                left = MAX_DISCARD_BYTES
                while left > 0:
                    chunk = self.rfile.read1(min(left, 65536))
                    if not chunk:
                        break
                    left -= len(chunk)
            except OSError:  # the time is up, or the client is gone
                pass

        def _authorized(self) -> bool:
            scheme, _, supplied = self.headers.get("Authorization", "").partition(" ")
            # http.server reads header bytes as latin-1; back to those bytes, they are the key as the client sent it.
            matches = hmac.compare_digest(supplied.strip(" \t").encode("latin-1", "replace"), api_key.encode())
            return scheme.lower() == "bearer" and matches

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/v1/chat/completions":
                return self._refuse(404, {"error": "not found"})
            if not self._authorized():
                # RFC 9110 15.5.2: a 401 must say which scheme the server accepts.
                return self._refuse(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            lengths = self.headers.get_all("Content-Length")
            if lengths is None:  # a chunked body, say: this server reads by length only
                return self._refuse(411, {"error": "Content-Length required"})
            # Digits, once (RFC 9110 8.6). int() alone takes "+49" and "4_9" too, and a proxy that reads those, or the
            # other one of two lengths, sees a different request than the one answered here.
            if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,20}", lengths[0].strip(" \t")):
                return self._refuse(400, {"error": "invalid Content-Length"})
            length = int(lengths[0])
            if length <= 0 or length > MAX_BODY_BYTES:
                return self._refuse(413, {"error": "invalid body size"})
            body = self.rfile.read(length)
            if len(body) < length:  # the client stopped sending; what arrived may still parse (RFC 9112 8)
                return self._send(400, {"error": "body is shorter than its Content-Length"})
            try:
                messages = validate_chat_request(json.loads(body))
            except UnicodeDecodeError:
                return self._send(400, {"error": "body must be UTF-8 JSON"})
            except RecursionError:  # Python 3.10-3.13 recurse per "[", so a 60 KB body overflows the stack
                return self._send(400, {"error": "body is nested too deeply"})
            except (json.JSONDecodeError, ValidationError) as exc:
                return self._send(400, {"error": str(exc)})
            except ValueError:  # Python refuses to convert an integer of more than 4300 digits
                return self._send(400, {"error": "a number in the body has too many digits"})
            reply = redact_output(mock_model(messages))
            self._send(200, {"choices": [{"message": {"role": "assistant", "content": reply}}]})

        def log_message(self, fmt: str, *args) -> None:  # never log headers or bodies
            # The request line is the client's: an escape sequence in it would be run by the terminal showing the log.
            line = re.sub(r"[\x00-\x1f\x7f-\x9f\\]", lambda m: "\\\\" if m[0] == "\\" else f"\\x{ord(m[0]):02x}", fmt % args)
            sys.stderr.write(f"{self.address_string()} {line}\n")

    return Handler


def main() -> None:
    # A header cannot carry white space around the key, so a key kept with some (a secret made from a file ends in a
    # newline) would refuse every request.
    api_key = os.environ.get("GATEWAY_API_KEY", "").strip()
    if len(api_key) < 16:
        raise SystemExit("GATEWAY_API_KEY must be set (16+ characters); refusing to start without auth")
    port = os.environ.get("PORT", "8080").strip()
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) < 65536:
        raise SystemExit(f"PORT must be a number from 1 to 65535, not {port!r}")
    gateway = ThreadingHTTPServer(("0.0.0.0", int(port)), make_handler(api_key))
    gateway.daemon_threads = False  # so that closing the server waits for the requests it has begun to answer
    # In its container the gateway is process 1, and Linux drops a SIGTERM that process 1 has no handler for: every
    # stop and rollout waited out the grace period and ended in SIGKILL. shutdown() waits for the loop in this thread
    # to end, so it runs in another.
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=gateway.shutdown).start())
    with gateway:
        gateway.serve_forever()


if __name__ == "__main__":
    main()
