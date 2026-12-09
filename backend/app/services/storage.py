"""Private file storage abstraction (Local filesystem for dev/test, Cloudflare R2 for production).

Security invariants:
- Storage keys are server-generated random hex strings (never user-supplied filenames).
- No public URLs or public bucket ACLs are ever created.
- Every read validates key format and containment so path traversal is impossible.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Protocol

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import ClientError

from app.core.config import Settings

# Strict allowlist for storage keys: 32-64 lowercase hex chars, optional _p<digits>.png suffix.
_STORAGE_KEY_RE = re.compile(r"^[a-f0-9]{32,64}(?:_p[0-9]{1,4}\.png)?$")


class StorageError(RuntimeError):
    """Raised when reading or writing private object storage fails."""


def validate_storage_key(storage_key: str) -> str:
    if not _STORAGE_KEY_RE.fullmatch(storage_key):
        raise StorageError("Invalid storage key format")
    return storage_key


class StorageBackend(Protocol):
    def put_original(self, storage_key: str, data: bytes, content_type: str) -> None: ...
    def get_original(self, storage_key: str) -> bytes: ...
    def iter_original(self, storage_key: str, chunk_size: int = 65536) -> Iterator[bytes]: ...
    def delete_original(self, storage_key: str) -> None: ...
    def put_preview(self, storage_key: str, data: bytes, content_type: str = "image/png") -> None: ...
    def get_preview(self, storage_key: str) -> bytes: ...
    def delete_preview(self, storage_key: str) -> None: ...


class LocalStorageBackend:
    """Private local directory storage used in development and automated tests."""

    def __init__(self, originals_dir: str, previews_dir: str) -> None:
        self._originals_root = Path(originals_dir).resolve()
        self._previews_root = Path(previews_dir).resolve()

    def _safe_path(self, root: Path, storage_key: str) -> Path:
        validate_storage_key(storage_key)
        root.mkdir(parents=True, exist_ok=True)
        candidate = (root / storage_key).resolve()
        if not candidate.is_relative_to(root):
            raise StorageError("Storage path escaped root directory")
        return candidate

    def put_original(self, storage_key: str, data: bytes, content_type: str) -> None:  # noqa: ARG002
        path = self._safe_path(self._originals_root, storage_key)
        path.write_bytes(data)

    def get_original(self, storage_key: str) -> bytes:
        path = self._safe_path(self._originals_root, storage_key)
        if not path.is_file():
            raise StorageError("Original object not found")
        return path.read_bytes()

    def iter_original(self, storage_key: str, chunk_size: int = 65536) -> Iterator[bytes]:
        path = self._safe_path(self._originals_root, storage_key)
        if not path.is_file():
            raise StorageError("Original object not found")

        def _reader() -> Iterator[bytes]:
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(chunk_size)
                    if not chunk:
                        break
                    yield chunk

        return _reader()

    def delete_original(self, storage_key: str) -> None:
        path = self._safe_path(self._originals_root, storage_key)
        path.unlink(missing_ok=True)

    def put_preview(self, storage_key: str, data: bytes, content_type: str = "image/png") -> None:  # noqa: ARG002
        path = self._safe_path(self._previews_root, storage_key)
        path.write_bytes(data)

    def get_preview(self, storage_key: str) -> bytes:
        path = self._safe_path(self._previews_root, storage_key)
        if not path.is_file():
            raise StorageError("Preview object not found")
        return path.read_bytes()

    def delete_preview(self, storage_key: str) -> None:
        path = self._safe_path(self._previews_root, storage_key)
        path.unlink(missing_ok=True)


class R2StorageBackend:
    """Private Cloudflare R2 (S3-compatible) storage used in production."""

    def __init__(
        self,
        endpoint_url: str,
        bucket_name: str,
        access_key_id: str,
        secret_access_key: str,
        region_name: str = "auto",
    ) -> None:
        self._bucket = bucket_name
        self._client = boto3.client(
            "s3",
            endpoint_url=endpoint_url,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            region_name=region_name,
            config=BotoConfig(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    def _put(self, prefix: str, storage_key: str, data: bytes, content_type: str) -> None:
        validate_storage_key(storage_key)
        try:
            self._client.put_object(
                Bucket=self._bucket,
                Key=f"{prefix}/{storage_key}",
                Body=data,
                ContentType=content_type,
            )
        except ClientError as exc:
            raise StorageError(f"R2 put failed: {exc.response['Error'].get('Code', 'unknown')}") from exc

    def _get(self, prefix: str, storage_key: str) -> bytes:
        validate_storage_key(storage_key)
        try:
            resp = self._client.get_object(Bucket=self._bucket, Key=f"{prefix}/{storage_key}")
            return resp["Body"].read()
        except ClientError as exc:
            raise StorageError(f"R2 get failed: {exc.response['Error'].get('Code', 'unknown')}") from exc

    def _delete(self, prefix: str, storage_key: str) -> None:
        validate_storage_key(storage_key)
        try:
            self._client.delete_object(Bucket=self._bucket, Key=f"{prefix}/{storage_key}")
        except ClientError as exc:
            raise StorageError(f"R2 delete failed: {exc.response['Error'].get('Code', 'unknown')}") from exc

    def put_original(self, storage_key: str, data: bytes, content_type: str) -> None:
        self._put("originals", storage_key, data, content_type)

    def get_original(self, storage_key: str) -> bytes:
        return self._get("originals", storage_key)

    def iter_original(self, storage_key: str, chunk_size: int = 65536) -> Iterator[bytes]:
        validate_storage_key(storage_key)
        try:
            resp = self._client.get_object(Bucket=self._bucket, Key=f"originals/{storage_key}")
        except ClientError as exc:
            raise StorageError(f"R2 get failed: {exc.response['Error'].get('Code', 'unknown')}") from exc

        body = resp["Body"]

        def _reader() -> Iterator[bytes]:
            try:
                for chunk in body.iter_chunks(chunk_size=chunk_size):
                    if chunk:
                        yield chunk
            finally:
                body.close()

        return _reader()

    def delete_original(self, storage_key: str) -> None:
        self._delete("originals", storage_key)

    def put_preview(self, storage_key: str, data: bytes, content_type: str = "image/png") -> None:
        self._put("previews", storage_key, data, content_type)

    def get_preview(self, storage_key: str) -> bytes:
        return self._get("previews", storage_key)

    def delete_preview(self, storage_key: str) -> None:
        self._delete("previews", storage_key)


def get_storage_backend(settings: Settings) -> StorageBackend:
    if settings.storage_backend == "r2":
        assert settings.r2_endpoint_url is not None
        assert settings.r2_bucket_name is not None
        assert settings.r2_access_key_id is not None
        assert settings.r2_secret_access_key is not None
        return R2StorageBackend(
            endpoint_url=settings.r2_endpoint_url,
            bucket_name=settings.r2_bucket_name,
            access_key_id=settings.r2_access_key_id.get_secret_value(),
            secret_access_key=settings.r2_secret_access_key.get_secret_value(),
            region_name=settings.r2_region,
        )
    return LocalStorageBackend(
        originals_dir=settings.originals_dir,
        previews_dir=settings.previews_dir,
    )
