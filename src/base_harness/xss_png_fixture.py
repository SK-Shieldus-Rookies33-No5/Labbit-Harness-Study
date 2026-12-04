"""Fixed, harmless 1×1 PNG used by the XSS upload and report contracts."""

from __future__ import annotations

from base64 import b64decode


PNG_1X1_RGBA = b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
    "AAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII="
)
