"""Loopback-only upload and extraction. No raw image files are written."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from time import monotonic

from .ocr import MAX_BYTES, extract_bytes, failure


class UploadHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def send(self, status, payload, mime="application/json"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def valid_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def do_GET(self):
        if not self.valid_host() or self.path != "/":
            return self.send(404, failure("Not found."))
        self.send(200, b"""<!doctype html><meta charset=utf-8><title>Screen Reader</title>
        <h1>Screen Reader</h1><label for=image>Choose screenshot</label><input id=image type=file accept='image/png,image/jpeg,image/webp'>
        <button id=read>Read image</button><pre id=result role=status></pre>
        <script>read.onclick=async()=>{if(!image.files[0])return;
        read.disabled=true; result.textContent='Reading image...';
        try{const r=await fetch('/drop',{method:'POST',headers:{'Content-Type':'application/octet-stream'},
        body:image.files[0]});result.textContent=JSON.stringify(await r.json(),null,2);}
        catch{result.textContent='Upload failed.';}finally{read.disabled=false;}};</script>""", "text/html; charset=utf-8")

    def do_POST(self):
        if self.path != "/drop" or not self.valid_host():
            return self.send(404, failure("Not found."))
        origin = f"http://127.0.0.1:{self.server.server_port}"
        if self.headers.get("Origin") != origin or self.headers.get("Content-Type") != "application/octet-stream":
            return self.send(403, failure("Upload must come from the local form."))
        lengths = self.headers.get_all("Content-Length") or []
        if self.headers.get("Transfer-Encoding") or len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 8:
            return self.send(400, failure("Invalid upload length."))
        length = int(lengths[0])
        if not 0 < length <= MAX_BYTES:
            return self.send(413, failure("Image exceeds the upload limit or is empty."))
        if not self.server.admit_upload():
            return self.send(429, failure("Upload limit reached. Try again in a minute."))
        try:
            deadline = monotonic() + 10
            data = bytearray()
            while len(data) < length:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError
                self.connection.settimeout(min(5, remaining))
                chunk = self.rfile.read1(min(65536, length - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            self.connection.settimeout(5)
        except TimeoutError:
            return self.send(408, failure("Upload timed out."))
        result = extract_bytes(data) if len(data) == length else failure("Incomplete upload.")
        self.send(422 if result["error"] else 200, result)


class UploadServer(HTTPServer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.uploads = []

    def admit_upload(self):
        now = monotonic()
        self.uploads = [t for t in self.uploads if now - t < 60]
        if len(self.uploads) >= 6:
            return False
        self.uploads.append(now)
        return True

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(5)
        return sock, address


def serve(port):
    with UploadServer(("127.0.0.1", port), UploadHandler) as server:
        print(f"Open http://127.0.0.1:{server.server_port}/", flush=True)
        server.serve_forever()
