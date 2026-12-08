"""Tests for LocalStorageBackend and R2StorageBackend (with mocked S3 client)."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from app.services.storage import LocalStorageBackend, R2StorageBackend, StorageError, validate_storage_key


def test_validate_storage_key_accepts_only_safe_keys():
    valid_orig = "a" * 64
    valid_prev = "b" * 48 + "_p1.png"
    assert validate_storage_key(valid_orig) == valid_orig
    assert validate_storage_key(valid_prev) == valid_prev


@pytest.mark.parametrize(
    "bad_key",
    [
        "../secret.pdf",
        "../../etc/passwd",
        "sub/dir/" + ("a" * 32),
        "A" * 64,
        "short",
        ("a" * 32) + ".exe",
        ("a" * 32) + "\x00.png",
    ],
)
def test_validate_storage_key_rejects_traversal_and_unsafe_names(bad_key):
    with pytest.raises(StorageError):
        validate_storage_key(bad_key)


def test_local_storage_roundtrip(tmp_path):
    backend = LocalStorageBackend(
        originals_dir=str(tmp_path / "originals"),
        previews_dir=str(tmp_path / "previews"),
    )
    key = "0123456789abcdef" * 4
    pkey = "0123456789abcdef" * 3 + "_p1.png"

    backend.put_original(key, b"pdf-bytes", "application/pdf")
    backend.put_preview(pkey, b"png-bytes")

    assert backend.get_original(key) == b"pdf-bytes"
    assert b"".join(backend.iter_original(key, chunk_size=3)) == b"pdf-bytes"
    assert backend.get_preview(pkey) == b"png-bytes"

    backend.delete_original(key)
    backend.delete_preview(pkey)
    with pytest.raises(StorageError):
        backend.get_original(key)


def test_r2_storage_uses_private_prefixes_without_public_acls():
    fake_client = MagicMock()
    fake_body = MagicMock()
    fake_body.read.return_value = b"secret-doc-bytes"
    fake_body.iter_chunks.return_value = [b"secret-", b"doc-bytes"]
    fake_client.get_object.return_value = {"Body": fake_body}

    with patch("app.services.storage.boto3.client", return_value=fake_client):
        backend = R2StorageBackend(
            endpoint_url="https://acct.r2.cloudflarestorage.com",
            bucket_name="trustvault-private",
            access_key_id="ak",
            secret_access_key="sk",
        )
        key = "f" * 64
        backend.put_original(key, b"secret-doc-bytes", "application/pdf")
        fake_client.put_object.assert_called_once_with(
            Bucket="trustvault-private",
            Key=f"originals/{key}",
            Body=b"secret-doc-bytes",
            ContentType="application/pdf",
        )
        assert "ACL" not in fake_client.put_object.call_args.kwargs
        assert backend.get_original(key) == b"secret-doc-bytes"
        assert b"".join(backend.iter_original(key, chunk_size=7)) == b"secret-doc-bytes"
        fake_body.close.assert_called_once()
