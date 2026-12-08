"""Isolated subprocess worker for untrusted PDF/image preview rendering."""
from __future__ import annotations

import argparse
import base64
import json
import sys

from PIL import Image

from app.services.documents import DocumentValidationError, render_document_previews


def _apply_posix_limits(cpu_seconds: int, memory_limit_mb: int) -> None:
    try:
        import resource
    except ImportError:
        return

    cpu_limit = max(1, int(cpu_seconds))
    mem_bytes = max(64, int(memory_limit_mb)) * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit, cpu_limit))
    if hasattr(resource, "RLIMIT_AS"):
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated TrustVault preview renderer")
    parser.add_argument("--content-type", required=True)
    parser.add_argument("--max-pages", type=int, required=True)
    parser.add_argument("--max-pixels", type=int, required=True)
    parser.add_argument("--cpu-seconds", type=int, required=True)
    parser.add_argument("--memory-limit-mb", type=int, required=True)
    args = parser.parse_args(argv)

    _apply_posix_limits(args.cpu_seconds, args.memory_limit_mb)
    # Safe in this dedicated single-shot subprocess (never mutated in the API process).
    Image.MAX_IMAGE_PIXELS = args.max_pixels

    raw_bytes = sys.stdin.buffer.read()
    try:
        pages = render_document_previews(
            raw_bytes,
            args.content_type,
            max_pages=args.max_pages,
            max_pixels=args.max_pixels,
        )
    except DocumentValidationError as exc:
        sys.stdout.write(json.dumps({"error": str(exc)}))
        return 2
    except Exception as exc:  # noqa: BLE001
        sys.stdout.write(json.dumps({"error": f"Failed to render document: {exc.__class__.__name__}"}))
        return 1

    payload = {
        "pages": [
            {
                "page_number": p.page_number,
                "width": p.width,
                "height": p.height,
                "png_b64": base64.b64encode(p.png_bytes).decode("ascii"),
            }
            for p in pages
        ]
    }
    sys.stdout.write(json.dumps(payload))
    return 0


if __name__ == "__main__":
    sys.exit(main())
