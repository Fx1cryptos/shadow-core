"""In-memory OCR. Only redacted line text crosses the module boundary."""
from collections import OrderedDict
import csv
import subprocess
from io import BytesIO, StringIO
from pathlib import Path
import shutil
import warnings

from .text_parser import redact_sensitive


def grayscale(source, Image):
    if "A" in source.getbands() or "transparency" in source.info:
        with source.convert("RGBA") as rgba, rgba.getchannel("A") as alpha, rgba.convert("L") as gray:
            page = Image.new("L", source.size, 255)
            page.paste(gray, mask=alpha)
            return page
    return source.convert("L")

MAX_BYTES = 4 * 1024 * 1024
MAX_PIXELS = 8_000_000
FORMATS = {"PNG", "JPEG", "WEBP"}
EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}


def failure(message):
    return {"text": "", "confidence": None, "sensitive_data_redacted": True, "error": message}


def extract_bytes(data):
    if not data or len(data) > MAX_BYTES:
        return failure("Choose an image between 1 byte and 4 MiB.")
    try:
        from PIL import Image
    except ImportError:
        return failure("Install Pillow in the workstation Python environment.")
    executable = shutil.which("tesseract")
    if not executable:
        return failure("Install the Tesseract executable and add it to PATH.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(BytesIO(data), formats=list(FORMATS)) as source:
                if max(source.size) > 8192 or source.width * source.height > MAX_PIXELS or getattr(source, "is_animated", False):
                    return failure("Choose a single frame image of at most 8 megapixels and 8192 pixels per side.")
                source.load()
                with grayscale(source, Image) as image:
                    image.info.clear()
                    buf = BytesIO()
                    image.save(buf, format="PNG")
        result = subprocess.run([executable, "stdin", "stdout", "tsv"], input=buf.getvalue(),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=12, check=True)
        if len(result.stdout) > 1_000_000:
            return failure("OCR output exceeded the limit.")
        rows = csv.DictReader(StringIO(result.stdout.decode("utf-8")), delimiter="\t", quoting=csv.QUOTE_NONE)
        columns = {"text", "conf", "page_num", "block_num", "par_num", "line_num"}
        if not columns.issubset(rows.fieldnames or []):
            return failure("Invalid OCR output.")
        lines = OrderedDict()
        scores = []
        for i, row in enumerate(rows):
            if i >= 5000:
                return failure("OCR returned too many text elements.")
            word = row["text"] or ""
            if not word.strip():
                continue
            key = tuple(row[k] for k in ("page_num", "block_num", "par_num", "line_num"))
            if len(word) > 256:
                return failure("Invalid OCR output.")
            lines.setdefault(key, []).append(word.translate({10: 32, 13: 32}))
            confidence = float(row["conf"])
            if 0 <= confidence <= 100:
                scores.append(confidence)
        text = redact_sensitive("\n".join(" ".join(words) for words in lines.values()))
        return {"text": text[:14000], "confidence": round(sum(scores) / len(scores) / 100, 3) if scores else None,
                "sensitive_data_redacted": True, "error": None}
    except (csv.Error, OSError, ValueError, RuntimeError, KeyError, IndexError, Image.DecompressionBombError,
            Image.DecompressionBombWarning, subprocess.SubprocessError, TypeError):
        return failure("Cannot read image or OCR did not finish.")


def extract_from_image(path):
    try:
        path = Path(path)
        if path.suffix.lower() not in EXTENSIONS or path.is_symlink() or not path.is_file():
            return failure("Choose a PNG, JPEG or WebP file.")
        with path.open("rb") as source:
            return extract_bytes(source.read(MAX_BYTES + 1))
    except (OSError, ValueError):
        return failure("Cannot open image.")
