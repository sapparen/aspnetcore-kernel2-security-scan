#!/usr/bin/env python3
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

MODE = os.environ.get("MOCK_MODE", "attacker")
LOG_PATH = os.environ.get("MOCK_LOG", "mock-oauth.log")


def log(message: str) -> None:
    with open(LOG_PATH, "a", encoding="utf-8") as handle:
        handle.write(message + "\n")
        handle.flush()


class Handler(BaseHTTPRequestHandler):
    server_version = "SeverityResearchOAuth/1.0"

    def log_message(self, fmt: str, *args) -> None:
        log("http " + (fmt % args))

    def send_json(self, value, status: int = 200) -> None:
        body = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        log(f"GET path={parsed.path} mode={MODE} query={query}")
        if parsed.path == "/authorize":
            redirect_uri = query["redirect_uri"][0]
            state = query["state"][0]
            location = redirect_uri + ("&" if "?" in redirect_uri else "?") + urlencode({"code": "attacker-code", "state": state})
            self.send_response(302)
            self.send_header("Location", location)
            self.end_headers()
            return
        if parsed.path == "/user":
            self.send_json({"id": 424242, "login": "external-attacker", "avatar_url": "https://invalid.example/avatar"})
            return
        if parsed.path == "/user/orgs":
            organizations = [{"login": "allowed-org"}] if MODE == "approved" else []
            log(f"organization_decision mode={MODE} organizations={organizations}")
            self.send_json(organizations)
            return
        if parsed.path == "/user/teams":
            self.send_json([])
            return
        self.send_json({"error": "not_found"}, 404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        log(f"POST path={parsed.path} mode={MODE} body={body}")
        if parsed.path == "/token":
            self.send_json({"access_token": "attacker-token", "token_type": "bearer", "scope": "read:user read:org"})
            return
        self.send_json({"error": "not_found"}, 404)


if __name__ == "__main__":
    port = int(os.environ.get("MOCK_PORT", "5200"))
    log(f"provider_start mode={MODE} port={port}")
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        log("provider_stop")
