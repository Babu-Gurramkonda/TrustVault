"""Verify the HMAC-SHA256 hash chain on audit_logs (supports read-only trustvault_audit_reader).

Usage:
  python -m scripts.verify_audit
  python -m scripts.verify_audit --require-checkpoints
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.services.audit import verify_audit_chain, verify_audit_checkpoints


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify TrustVault audit hash chain and optional external checkpoints.")
    parser.add_argument(
        "--require-checkpoints",
        action="store_true",
        help="Fail if the external checkpoint file is missing.",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    url = os.environ.get("TEST_AUDIT_READER_DATABASE_URL") or settings.app_database_url.get_secret_value()
    engine = create_engine(url, future=True)
    try:
        with Session(engine) as db:
            res = verify_audit_chain(db, settings.audit_hmac_key.get_secret_value())
            if not res.valid:
                print(f"AUDIT CHAIN INVALID at seq={res.broken_at_seq}: {res.reason}", file=sys.stderr)
                return 1
            print(f"OK: audit chain verified ({res.total_entries} entries, last_seq={res.last_seq}).")

            ckpt_path = Path(settings.audit_checkpoint_path)
            if ckpt_path.is_file() or args.require_checkpoints:
                ckpt_res = verify_audit_checkpoints(
                    db,
                    checkpoint_path=str(ckpt_path),
                    checkpoint_key=settings.audit_checkpoint_key.get_secret_value(),
                )
                if not ckpt_res.valid:
                    print(
                        f"AUDIT CHECKPOINTS INVALID at seq={ckpt_res.broken_at_seq}: {ckpt_res.reason}",
                        file=sys.stderr,
                    )
                    return 1
                print(
                    f"OK: external checkpoints verified ({ckpt_res.total_checkpoints} entries, last_seq={ckpt_res.last_seq})."
                )
    finally:
        engine.dispose()

    return 0


if __name__ == "__main__":
    sys.exit(main())
