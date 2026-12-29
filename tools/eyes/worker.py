"""One submitted image in, one small JSON result out. No camera, files or network input."""
import json
import os
import struct
import sys
import zlib

MAX_BYTES = 1_048_576
MAX_PIXELS = 4_000_000
PNG = b"\x89PNG\r\n\x1a\n"


def png_dimensions(data):
    pos, dimensions, has_data = 8, None, False
    while pos + 12 <= len(data):
        size, kind = struct.unpack_from(">I4s", data, pos)
        end = pos + 12 + size
        if end > len(data) or kind in (b"acTL", b"fcTL", b"fdAT"):
            raise ValueError
        if zlib.crc32(data[pos + 4:end - 4]) != struct.unpack_from(">I", data, end - 4)[0]:
            raise ValueError
        if pos == 8:
            if kind != b"IHDR" or size != 13:
                raise ValueError
            dimensions = struct.unpack_from(">II", data, pos + 8)
            if not all(dimensions) or dimensions[0] * dimensions[1] > MAX_PIXELS:
                raise ValueError
        elif kind == b"IHDR":
            raise ValueError
        if kind == b"IDAT":
            has_data = True
        if kind == b"IEND" and size == 0 and end == len(data) and has_data:
            return dimensions
        pos = end
    raise ValueError


def run():
    if len(sys.argv) != 2 or sys.argv[1] not in ("image/png", "image/jpeg"):
        return 2
    mime = sys.argv[1]
    data = sys.stdin.buffer.read(MAX_BYTES + 1)
    if not 0 < len(data) <= MAX_BYTES:
        return 2
    if mime == "image/png":
        if not data.startswith(PNG):
            return 2
        try:
            expected = png_dimensions(data)
        except ValueError:
            return 2
    else:
        if not data.startswith(b"\xff\xd8\xff") or not data.endswith(b"\xff\xd9"):
            return 2
        expected = None

    # Apply limits before importing the native decoder.
    if sys.platform.startswith("linux"):
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
    os.environ.update(OPENCV_IO_MAX_IMAGE_PIXELS=str(MAX_PIXELS),
                      OPENCV_IO_MAX_IMAGE_WIDTH=str(MAX_PIXELS),
                      OPENCV_IO_MAX_IMAGE_HEIGHT=str(MAX_PIXELS),
                      OPENCV_OPENCL_RUNTIME="disabled", OPENBLAS_NUM_THREADS="1",
                      OMP_NUM_THREADS="1")
    import cv2
    import numpy as np

    cv2.setNumThreads(1)
    cv2.ocl.setUseOpenCL(False)
    try:
        gray = cv2.imdecode(np.frombuffer(data, dtype=np.uint8),
                            cv2.IMREAD_GRAYSCALE | cv2.IMREAD_IGNORE_ORIENTATION)
        if gray is None:
            return 2
        height, width = gray.shape
        if not 0 < width * height <= MAX_PIXELS or (expected and expected != (width, height)):
            return 2
        # Resize sharpness input only, so comparisons are less resolution dependent.
        scale = min(1.0, 512 / max(width, height))
        sample = (cv2.resize(gray, (max(1, round(width * scale)), max(1, round(height * scale))),
                             interpolation=cv2.INTER_AREA) if scale < 1 else gray)
        sharpness = float(cv2.Laplacian(sample, cv2.CV_32F).var())
        quality = {
            "meanBrightness": round(float(gray.mean()), 3),
            "darkFraction": round(float(np.count_nonzero(gray <= 16)) / gray.size, 6),
            "brightFraction": round(float(np.count_nonzero(gray >= 239)) / gray.size, 6),
            "laplacianVariance": round(sharpness, 3),
        }
        print(json.dumps({"width": width, "height": height, "quality": quality}, allow_nan=False))
        return 0
    except cv2.error:
        return 2


if __name__ == "__main__":
    try:
        sys.exit(run())
    except Exception:
        sys.exit(1)
