"""Tests for LocalStorageBackend and R2StorageBackend (with mocked S3 client)."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from app.core.config import Settings
from app.services.storage import (
    LocalStorageBackend,
    R2StorageBackend,
    StorageError,
    get_storage_backend,
    validate_storage_key,
)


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


def test_r2_storage_boto_config_and_region_endpoint_passthrough():
    fake_client = MagicMock()
    with patch("app.services.storage.boto3.client", return_value=fake_client) as mock_client:
        settings = Settings(
            _env_file=None,
            app_database_url="postgresql+psycopg://trustvault_app:pw@localhost:5432/trustvault",
            audit_hmac_key="a" * 40,
            audit_pii_key="b" * 40,
            audit_checkpoint_key="c" * 40,
            storage_backend="r2",
            r2_endpoint_url="https://s3.us-west-004.backblazeb2.com",
            r2_bucket_name="b2-private-bucket",
            r2_access_key_id="b2-key-id",
            r2_secret_access_key="b2-app-key",
            r2_region="us-west-004",
        )
        backend = get_storage_backend(settings)
        assert isinstance(backend, R2StorageBackend)

    mock_client.assert_called_once()
    call_args, call_kwargs = mock_client.call_args
    assert call_args[0] == "s3"
    assert call_kwargs["endpoint_url"] == "https://s3.us-west-004.backblazeb2.com"
    assert call_kwargs["region_name"] == "us-west-004"
    assert call_kwargs["aws_access_key_id"] == "b2-key-id"
    assert call_kwargs["aws_secret_access_key"] == "b2-app-key"

    boto_cfg = call_kwargs["config"]
    assert boto_cfg.signature_version == "s3v4"
    assert boto_cfg.s3 == {"addressing_style": "path"}
    assert boto_cfg.request_checksum_calculation == "when_required"
    assert boto_cfg.response_checksum_validation == "when_required"


def test_r2_storage_preview_and_delete_operations():
    fake_client = MagicMock()
    fake_body = MagicMock()
    fake_body.read.return_value = b"preview-png-bytes"
    fake_client.get_object.return_value = {"Body": fake_body}

    with patch("app.services.storage.boto3.client", return_value=fake_client):
        backend = R2StorageBackend(
            endpoint_url="https://s3.us-west-004.backblazeb2.com",
            bucket_name="b2-private-bucket",
            access_key_id="ak",
            secret_access_key="sk",
            region_name="us-west-004",
        )
        orig_key = "a" * 64
        prev_key = "b" * 48 + "_p1.png"

        backend.put_preview(prev_key, b"preview-png-bytes")
        fake_client.put_object.assert_called_once_with(
            Bucket="b2-private-bucket",
            Key=f"previews/{prev_key}",
            Body=b"preview-png-bytes",
            ContentType="image/png",
        )
        assert "ACL" not in fake_client.put_object.call_args.kwargs

        assert backend.get_preview(prev_key) == b"preview-png-bytes"
        fake_client.get_object.assert_called_once_with(
            Bucket="b2-private-bucket",
            Key=f"previews/{prev_key}",
        )

        backend.delete_original(orig_key)
        backend.delete_preview(prev_key)
        assert fake_client.delete_object.call_args_list[0].kwargs == {
            "Bucket": "b2-private-bucket",
            "Key": f"originals/{orig_key}",
        }
        assert fake_client.delete_object.call_args_list[1].kwargs == {
            "Bucket": "b2-private-bucket",
            "Key": f"previews/{prev_key}",
        }


def test_r2_storage_maps_client_errors_to_storage_error():
    err_404 = ClientError({"Error": {"Code": "NoSuchKey", "Message": "Not Found"}}, "GetObject")
    err_500 = ClientError({"Error": {"Code": "InternalError", "Message": "Oops"}}, "PutObject")
    err_del = ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "DeleteObject")

    fake_client = MagicMock()
    fake_client.put_object.side_effect = err_500
    fake_client.get_object.side_effect = err_404
    fake_client.delete_object.side_effect = err_del

    with patch("app.services.storage.boto3.client", return_value=fake_client):
        backend = R2StorageBackend(
            endpoint_url="https://s3.us-west-004.backblazeb2.com",
            bucket_name="b2-private-bucket",
            access_key_id="ak",
            secret_access_key="sk",
            region_name="us-west-004",
        )
        orig_key = "c" * 64
        prev_key = "d" * 48 + "_p1.png"

        with pytest.raises(StorageError, match="R2 put failed: InternalError"):
            backend.put_original(orig_key, b"data", "application/pdf")
        with pytest.raises(StorageError, match="R2 put failed: InternalError"):
            backend.put_preview(prev_key, b"png")
        with pytest.raises(StorageError, match="R2 get failed: NoSuchKey"):
            backend.get_original(orig_key)
        with pytest.raises(StorageError, match="R2 get failed: NoSuchKey"):
            backend.get_preview(prev_key)
        with pytest.raises(StorageError, match="R2 get failed: NoSuchKey"):
            backend.iter_original(orig_key)
        with pytest.raises(StorageError, match="R2 delete failed: AccessDenied"):
            backend.delete_original(orig_key)
        with pytest.raises(StorageError, match="R2 delete failed: AccessDenied"):
            backend.delete_preview(prev_key)
