"""Record the publish requests a native client sends, for the publish tests.

Each write request becomes <n>-<method>.body and <n>-<method>.json (method,
path, and every header but Authorization, whose scheme alone is kept). GET
and HEAD answer 404, which is what a registry holding nothing yet says, and
each is appended to reads.jsonl (method, path, Authorization scheme, and
after: how many writes preceded it), so the tests can replay the reads a
deploy makes, in place, with the token it deploys with.
capture.sh drives npm, twine and mvn against it.

    python3 -I capture.py <out-dir> <port>
"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUT = sys.argv[1]
PORT = int(sys.argv[2])
COUNT = [0]


class Capture(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _record(self, status, body=b""):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else b""
        COUNT[0] += 1
        stem = os.path.join(OUT, "%03d-%s" % (COUNT[0], self.command.lower()))
        headers = {k: v for k, v in self.headers.items() if k.lower() != "authorization"}
        auth = self.headers.get("Authorization", "")
        headers["Authorization-Scheme"] = auth.split(" ", 1)[0] if auth else ""
        with open(stem + ".json", "w") as f:
            json.dump({"method": self.command, "path": self.path, "headers": headers}, f, indent=2, sort_keys=True)
        with open(stem + ".body", "wb") as f:
            f.write(data)
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        with open(os.path.join(OUT, "reads.jsonl"), "a") as f:
            row = {"method": self.command, "path": self.path, "scheme": auth.split(" ", 1)[0] if auth else "", "after": COUNT[0]}
            f.write(json.dumps(row, sort_keys=True) + "\n")
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_HEAD = do_GET

    def do_PUT(self):
        self._record(201, b'{"ok":true}')

    def do_POST(self):
        self._record(200, b"OK")

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", PORT), Capture).serve_forever()
