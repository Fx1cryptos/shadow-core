from http.client import HTTPConnection
from io import BytesIO
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

from PIL import Image

from shadow_core.tools.screentool import run_screen_action
from shadow_core.tools.screentool.file_server import UploadHandler, UploadServer
from shadow_core.tools.screentool.ocr import MAX_BYTES, extract_bytes
from shadow_core.tools.screentool.text_parser import redact_sensitive


def synthetic_png():
    out = BytesIO()
    with Image.new("RGB", (60, 60), "white") as image:
        image.save(out, "PNG")
    return out.getvalue()


class ScreenTests(unittest.TestCase):
    @patch("shadow_core.tools.screentool.ocr.shutil.which", return_value="/fixture/tesseract")
    @patch("shadow_core.tools.screentool.ocr.subprocess.run")
    def test_rejects_tiff_before_ocr_even_with_png_filename(self, run, _which):
        with TemporaryDirectory() as folder:
            path = Path(folder, "screenshot.png")
            with Image.new("I", (8, 8), 42) as image:
                image.save(path, format="TIFF")
            report = run_screen_action("image", path=path)
            self.assertTrue(report["error"])
            self.assertEqual(report["text"], "")
            run.assert_not_called()

    def test_payment_labels_and_blank_lines(self):
        for label in ["Cardholder", "Card #", "Security-code", "C V V", "CVC123", "PAN", "Payment", "Visa",
                      "American Express", "Valid until", "DebitCard", "CreditCard", "Master Card",
                      "CardVerificationValue", "CardVerificationCode"]:
            with self.subTest(label=label):
                text = redact_sensitive(label + " private\n   \nJane Doe\nClinic")
                self.assertEqual(text, "[REDACTED]\n[REDACTED]\nClinic")

    def test_suppress_sensitive_text_even_without_digits(self):
        for label in ["PIN", "EXP", "Passcode", "Password", "OTP", "Verification code", "O T P", "P.I.N.", "pass word",
                      "pass-code", "One-time code", "Recovery code", "API key", "Access token"]:
            with self.subTest(label=label):
                self.assertEqual(redact_sensitive(label + ": private\nsecret\nNotes"),
                                 "[REDACTED]\n[REDACTED]\nNotes")

    def test_redaction(self):
        text = redact_sensitive("Receipt 9182\nCard number: 4000 0000 0000 0002\nJane Doe\nCVV\n１２３\nClinic")
        for value in ["9182", "4000", "0002", "１２３", "Jane Doe", "CVV"]:
            self.assertNotIn(value, text)
        self.assertIn("Clinic", text)

    @patch("shadow_core.tools.screentool.ocr.shutil.which", return_value="/fixture/tesseract")
    @patch("shadow_core.tools.screentool.ocr.subprocess.run")
    def test_ocr_and_content_validation(self, run, _which):
        tsv = ("page_num\tblock_num\tpar_num\tline_num\tconf\ttext\n"
               "1\t1\t1\t1\t95\tClinic\n1\t1\t1\t2\t80\t1111-1111-1111-1111\n")
        run.return_value = subprocess.CompletedProcess([], 0, tsv.encode(), b"private")
        oversized = BytesIO()
        Image.new("L", (8193, 1)).save(oversized, "PNG")
        self.assertIsNotNone(extract_bytes(oversized.getvalue())["error"])
        run.assert_not_called()
        data = synthetic_png()
        with TemporaryDirectory() as folder:
            path = Path(folder, "example.png")
            path.write_bytes(data)
            report = run_screen_action("image", path=path)
            self.assertEqual(report["text"], "Clinic\n****-****-****-****")
            self.assertEqual(report["confidence"], 0.875)
            self.assertEqual(len(run_screen_action("directory", dir_path=folder)["results"]), 1)
        self.assertEqual(run.call_args.args[0], ["/fixture/tesseract", "stdin", "stdout", "tsv"])
        self.assertIsNotNone(extract_bytes(b"not an image")["error"])
        run.return_value = subprocess.CompletedProcess([], 0, tsv.encode() + b"x" * 150000, b"")
        self.assertIsNotNone(extract_bytes(data)["error"])
        run.side_effect = subprocess.TimeoutExpired([], 12)
        self.assertIsNotNone(extract_bytes(data)["error"])

    @patch("shadow_core.tools.screentool.ocr.shutil.which", return_value="/fixture/tesseract")
    @patch("shadow_core.tools.screentool.ocr.subprocess.run")
    def test_transparency_composited_before_ocr(self, run, _which):
        data = BytesIO()
        with Image.new("RGBA", (2, 1), (0, 0, 0, 0)) as source:
            source.putpixel((1, 0), (0, 0, 0, 255))
            source.save(data, "PNG")
        run.return_value = subprocess.CompletedProcess([], 0,
            b"page_num\tblock_num\tpar_num\tline_num\tconf\ttext\n", b"")
        self.assertIsNone(extract_bytes(data.getvalue())["error"])
        with Image.open(BytesIO(run.call_args.kwargs["input"])) as page:
            self.assertEqual(page.mode, "L")
            self.assertEqual(page.getpixel((0, 0)), 255)
            self.assertEqual(page.getpixel((1, 0)), 0)

    @patch("shadow_core.tools.screentool.ocr.shutil.which", return_value=None)
    def test_missing_ocr(self, _which):
        self.assertIn("Tesseract", extract_bytes(synthetic_png())["error"])

    @patch("shadow_core.tools.screentool.ocr.shutil.which", return_value="/fixture/tesseract")
    @patch("shadow_core.tools.screentool.ocr.subprocess.run")
    def test_upload_rejects_tiff_content(self, run, _which):
        body = BytesIO()
        with Image.new("RGB", (8, 8)) as image:
            image.save(body, "TIFF")
        with UploadServer(("127.0.0.1", 0), UploadHandler) as server:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                with CloseConnection(server.server_port) as connection:
                    connection.request("POST", "/drop", body.getvalue(), headers={
                        "Content-Type": "application/octet-stream",
                        "Origin": f"http://127.0.0.1:{server.server_port}",
                    })
                    response = connection.getresponse()
                    self.assertEqual(response.status, 422)
                    response.read()
                run.assert_not_called()
            finally:
                server.shutdown()
                thread.join()

    @patch("shadow_core.tools.screentool.ocr.shutil.which", return_value="/fixture/tesseract")
    def test_upload_bounds_and_origin(self, _which):
        with UploadServer(("127.0.0.1", 0), UploadHandler) as server:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                origin = f"http://127.0.0.1:{server.server_port}"
                headers = {"Content-Type": "application/octet-stream", "Origin": origin}
                def request(method, path, body=None, req_headers=None):
                    with CloseConnection(server.server_port) as connection:
                        connection.request(method, path, body, headers=req_headers or {})
                        response = connection.getresponse()
                        response.read()
                        return response.status
                self.assertEqual(request("GET", "/"), 200)
                self.assertEqual(request("GET", "/../"), 404)
                self.assertEqual(request("POST", "/drop", b"x"), 403)
                with patch("shadow_core.tools.screentool.file_server.monotonic", side_effect=[0, 0, 11]):
                    self.assertEqual(request("POST", "/drop", b"x", headers), 408)
                with patch("shadow_core.tools.screentool.file_server.monotonic", return_value=0):
                    self.assertEqual(request("POST", "/drop", b"x", headers), 422)
                self.assertEqual(request("POST", "/drop", b"", dict(headers, **{
                    "Content-Length": str(MAX_BYTES + 1)})), 413)
                with patch("shadow_core.tools.screentool.file_server.extract_bytes",
                           return_value={"error": None}) as ocr:
                    with patch("shadow_core.tools.screentool.file_server.monotonic", return_value=60):
                        for _ in range(6):
                            self.assertEqual(request("POST", "/drop", b"x", headers), 200)
                        self.assertEqual(request("POST", "/drop", b"x", headers), 429)
                        self.assertEqual(ocr.call_count, 6)
                    with patch("shadow_core.tools.screentool.file_server.monotonic", return_value=120):
                        self.assertEqual(request("POST", "/drop", b"x", headers), 200)
            finally:
                server.shutdown()
                thread.join()


class CloseConnection(HTTPConnection):
    def __init__(self, port):
        super().__init__("127.0.0.1", port, timeout=2)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()


if __name__ == "__main__":
    unittest.main()
