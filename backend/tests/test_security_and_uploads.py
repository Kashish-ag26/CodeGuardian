"""Tests for upload validation, ZIP extraction security, GitHub SSRF checks, and secret redaction."""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from app.services.github_service import GitHubError, assert_public_host, parse_github_url, validate_branch
from app.services.upload_service import IngestStats, UploadValidationError, extract_zip_safely
from app.utils.redaction import mask_secret, redact_scanner_message, redact_text


def _make_zip(path: Path, entries: list[tuple[str, bytes, int | None]]) -> Path:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if mode is not None:
                info.external_attr = mode << 16
            zf.writestr(info, data)
    return path


def test_zip_slip_rejected(tmp_path: Path):
    z = _make_zip(tmp_path / "evil.zip", [("../escape.py", b"print(1)", None)])
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(UploadValidationError, match="Unsafe path"):
        extract_zip_safely(z, dest, IngestStats())


def test_zip_symlink_rejected(tmp_path: Path):
    z = _make_zip(tmp_path / "sym.zip", [("link.py", b"/etc/passwd", 0o120777)])
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(UploadValidationError, match="Symbolic links"):
        extract_zip_safely(z, dest, IngestStats())


def test_zip_bomb_compression_ratio_rejected(tmp_path: Path):
    # 2 MB of zeros compresses to ~2 KB (ratio ~1000x > default 150x)
    z = _make_zip(tmp_path / "bomb.zip", [("big.txt", b"0" * (2 * 1024 * 1024), None)])
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(UploadValidationError, match="compression ratio|archive bomb"):
        extract_zip_safely(z, dest, IngestStats())


def test_zip_valid_extraction_and_nested_skipped(tmp_path: Path):
    z = _make_zip(
        tmp_path / "ok.zip",
        [
            ("app/main.py", b"print('hi')", None),
            ("app/inner.zip", b"not-extracted", None),
            ("app/photo.exe", b"binary", None),
        ],
    )
    dest = tmp_path / "out"
    dest.mkdir()
    stats = IngestStats()
    extract_zip_safely(z, dest, stats)
    assert stats.files_written == 1
    assert stats.skipped_nested_archives == 1
    assert stats.skipped_disallowed == 1
    assert (dest / "app" / "main.py").is_file()
    assert not (dest / "app" / "inner.zip").exists()
    assert not (dest / "app" / "photo.exe").exists()


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://github.com/owner/repo",
        "https://localhost/owner/repo",
        "https://127.0.0.1/owner/repo",
        "https://169.254.169.254/latest/meta-data",
        "https://evil.com/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://github.com:8443/owner/repo",
        "https://github.com/owner/../../etc",
    ],
)
def test_github_url_validation_rejects_unsafe(bad_url: str):
    with pytest.raises(GitHubError):
        parse_github_url(bad_url)


def test_github_url_valid_and_branch():
    ref = parse_github_url("https://github.com/pallets/flask/tree/main")
    assert ref.owner == "pallets"
    assert ref.repo == "flask"
    assert ref.branch == "main"
    assert validate_branch("feature/auth-1.0") == "feature/auth-1.0"
    with pytest.raises(GitHubError):
        validate_branch("../evil")


def test_ssrf_blocks_untrusted_host():
    with pytest.raises(GitHubError, match="untrusted host"):
        assert_public_host("127.0.0.1")


def test_nat64_effective_ip_still_blocks_private_v4():
    import ipaddress
    from app.services.github_service import _effective_ip

    pub = _effective_ip(ipaddress.ip_address("64:ff9b::14cf:4955"))
    assert str(pub) == "20.207.73.85" and not pub.is_private
    priv = _effective_ip(ipaddress.ip_address("64:ff9b::7f00:1"))
    assert str(priv) == "127.0.0.1" and priv.is_loopback


def test_secret_redaction_masks_credentials():
    raw_aws = "AKIA" + "Z7EXAMPLE4TESTQX"
    raw_ghp = "ghp_" + "FakeTestToken0000000000000000000abcd"
    raw_stripe = "sk_live_" + "51FakeTestKey0000000000000000aBcDeFgHiJkLmNoPq"
    sample = f'AWS_ACCESS_KEY_ID = "{raw_aws}"\nTOKEN = "{raw_ghp}"\nSTRIPE = "{raw_stripe}"\nDB_PASSWORD = "MySuperSecretPassword123"'
    redacted = redact_text(sample)
    assert redacted is not None
    for s in (raw_aws, raw_ghp, raw_stripe, "MySuperSecretPassword123"):
        assert s not in redacted
    assert mask_secret("abcdefghijkl1234").startswith("abcd")
    assert mask_secret("abcdefghijkl1234").endswith("1234")
    msg = redact_scanner_message("Possible hardcoded password: 'SuperSecret_Test_Password_123'")
    assert "SuperSecret_Test_Password_123" not in msg
