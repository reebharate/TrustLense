import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from src.pipeline import analyze_content, get_demo_scenarios, rewrite_to_safe_version


ROOT = Path(__file__).parent
STATIC_DIR = ROOT / "static"


class AppHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/demo-scenarios":
            self._send_json({"scenarios": get_demo_scenarios()})
            return
        if parsed.path in {"/", "/index.html"}:
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        content_length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(content_length).decode("utf-8") if content_length else "{}"

        try:
            payload = json.loads(body or "{}")
        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON payload."}, status=400)
            return

        if parsed.path == "/api/analyze":
            self._send_json(
                analyze_content(
                    content=payload.get("content", ""),
                    context=payload.get("context", "message"),
                    sender=payload.get("sender", ""),
                )
            )
            return

        if parsed.path == "/api/rewrite":
            self._send_json(
                rewrite_to_safe_version(
                    content=payload.get("content", ""),
                    tone=payload.get("tone", "calm"),
                )
            )
            return

        self._send_json({"error": "Route not found."}, status=404)

    def end_headers(self):
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()

    def _send_json(self, payload, status=200):
        response = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def run():
    server = ThreadingHTTPServer(("127.0.0.1", 8000), AppHandler)
    print("TrustLens running at http://127.0.0.1:8000")
    server.serve_forever()


if __name__ == "__main__":
    run()
