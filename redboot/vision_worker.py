"""Read one untrusted screenshot on stdin and return bounded JSON on stdout."""

import io
import json
import shutil
import subprocess
import sys

import zxingcpp
from PIL import Image, ImageOps

MAX_BYTES = 4 * 1024 * 1024
MAX_PIXELS = 6_000_000


def read(data):
    if not 0 < len(data) <= MAX_BYTES:
        raise ValueError("size")
    with Image.open(io.BytesIO(data), formats=("PNG", "JPEG")) as original:
        w, h = original.size
        if w * h > MAX_PIXELS or max(w, h) > 6000 or getattr(original, "is_animated", False):
            raise ValueError("dimensions")
        image = ImageOps.exif_transpose(original.convert("L"))
    image.thumbnail((2000, 2000))
    codes = zxingcpp.read_barcodes(image, formats=zxingcpp.QRCode)
    urls = []
    for code in codes[:8]:
        raw = code.bytes.decode("utf8", errors="replace").strip()
        if raw.lower().startswith(("https://", "http://")) and len(raw) <= 2048:
            urls.append(raw)
    # Never return other QR payloads such as Wi-Fi passwords, OTP seeds and contact cards.
    content = ""
    if not codes and shutil.which("tesseract"):
        png = io.BytesIO()
        image.save(png, format="PNG")
        try:
            result = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", "eng+rus", "--psm", "6"],
                input=png.getvalue(),
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=8,
            )
            if not result.returncode:
                content = result.stdout.decode("utf8", errors="replace")[:5000].strip()
        except (TimeoutError, subprocess.TimeoutExpired, OSError):
            pass
    return {"qr": len(codes), "urls": urls, "ocr": content}


if __name__ == "__main__":
    try:
        print(json.dumps(read(sys.stdin.buffer.read(MAX_BYTES + 1)), ensure_ascii=False))
    except Exception:
        # Avoid printing decoder errors that might contain user content.
        raise SystemExit(1) from None
