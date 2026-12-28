"""Exercise the actual worker with generated, non-sensitive images."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

import cv2
import numpy as np

WORKER = Path(__file__).with_name("worker.py")


def encode(image, suffix=".png"):
    ok, output = cv2.imencode(suffix, image)
    assert ok
    return output.tobytes()


def run(data, mime="image/png"):
    return subprocess.run([sys.executable, "-I", "-B", str(WORKER), mime],
                          input=data, capture_output=True, timeout=5)


class QualityTest(unittest.TestCase):
    def test_png_dimensions_exposure_and_sharpness(self):
        dark = np.zeros((50, 40), dtype=np.uint8)
        grid = ((np.indices(dark.shape).sum(axis=0) % 2) * 255).astype(np.uint8)
        first, second = [json.loads(run(encode(image)).stdout) for image in (dark, grid)]
        self.assertEqual((first["width"], first["height"]), (40, 50))
        self.assertEqual(first["quality"], dict(meanBrightness=0, darkFraction=1,
                                                brightFraction=0, laplacianVariance=0))
        self.assertAlmostEqual(second["quality"]["meanBrightness"], 127.5)
        self.assertEqual(second["quality"]["brightFraction"], 0.5)
        self.assertGreater(second["quality"]["laplacianVariance"], 0)

    def test_jpeg_decode(self):
        image = encode(np.full((72, 96), 180, dtype=np.uint8), ".jpg")
        result = run(image, "image/jpeg")
        self.assertEqual(result.returncode, 0)
        decoded = json.loads(result.stdout)
        self.assertEqual((decoded["width"], decoded["height"]), (96, 72))
        self.assertAlmostEqual(decoded["quality"]["meanBrightness"], 180, delta=1)

    def test_bad_png_and_jpeg(self):
        for extension, mime in ((".png", "image/png"), (".jpg", "image/jpeg")):
            data = encode(np.zeros((15, 15), dtype=np.uint8), extension)
            for corrupt in (b"not an image", data[:-9], data + b"trailing data"):
                with self.subTest(mime=mime):
                    self.assertEqual(run(corrupt, mime).returncode, 2)
        data = bytearray(encode(np.zeros((15, 15), dtype=np.uint8)))
        data[29] ^= 1
        self.assertEqual(run(data).returncode, 2)

    def test_mime_mismatch(self):
        data = encode(np.zeros((15, 15), dtype=np.uint8))
        self.assertEqual(run(data, "image/jpeg").returncode, 2)

    def test_compressed_byte_limit(self):
        self.assertEqual(run(bytes(1024 * 1024 + 1)).returncode, 2)

    def test_pixel_limit_png_and_jpeg(self):
        limit = np.zeros((2000, 2000), dtype=np.uint8)
        over = np.zeros((2000, 2001), dtype=np.uint8)
        for suffix, mime in ((".png", "image/png"), (".jpg", "image/jpeg")):
            with self.subTest(mime=mime):
                self.assertEqual(run(encode(limit, suffix), mime).returncode, 0)
                self.assertEqual(run(encode(over, suffix), mime).returncode, 2)


if __name__ == "__main__":
    unittest.main()
