"""Secure ingestion of uploaded files and ZIP archives.

Protections: extension allow-list, upload size cap, ZIP Slip/path traversal checks, symlink rejection,
encrypted-entry rejection, file-count / decompressed-size / per-file / compression-ratio limits
(archive-bomb protection), and no recursive extraction of nested archives.
"""
from __future__ import annotations

import os
import re
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import UploadFile

from app.config import get_settings
from app.utils.files import ARCHIVE_EXTENSIONS, is_allowed_file, is_safe_relative_path, safe_join

CHUNK = 1024 * 1024


class UploadValidationError(ValueError):
    """Raised for client-side problems; message is safe to return to the user."""


@dataclass
class IngestStats:
    files_written: int = 0
    bytes_written: int = 0
    skipped_disallowed: int = 0
    skipped_nested_archives: int = 0
    skipped_too_large: int = 0
    notes: list[str] = field(default_factory=list)


_SAFE_NAME = re.compile(r"[^A-Za-z0-9._\- ]+")


def sanitize_filename(name: str) -> str:
    base = os.path.basename((name or "").replace("\\", "/")).strip()
    base = _SAFE_NAME.sub("_", base)[:200]
    if not base or base in (".", ".."):
        raise UploadValidationError("Invalid file name")
    return base


async def save_upload_stream(upload: UploadFile, dest: Path, remaining_budget: int) -> int:
    """Stream an UploadFile to disk, enforcing the remaining byte budget."""
    written = 0
    with open(dest, "wb") as out:
        while True:
            chunk = await upload.read(CHUNK)
            if not chunk:
                break
            written += len(chunk)
            if written > remaining_budget:
                out.close()
                dest.unlink(missing_ok=True)
                raise UploadValidationError(f"Upload exceeds the {get_settings().max_upload_size_mb} MB limit")
            out.write(chunk)
    return written


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def extract_zip_safely(zip_path: Path, dest: Path, stats: IngestStats) -> None:
    s = get_settings()
    max_total = s.max_extracted_size_mb * 1024 * 1024
    max_file = s.max_single_file_mb * 1024 * 1024
    if not zipfile.is_zipfile(zip_path):
        raise UploadValidationError("File is not a valid ZIP archive")
    try:
        zf = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError) as e:
        raise UploadValidationError("Corrupted ZIP archive") from e
    with zf:
        infos = zf.infolist()
        if len(infos) > s.max_archive_files:
            raise UploadValidationError(f"Archive contains too many entries ({len(infos)} > {s.max_archive_files})")
        declared_total = 0
        for info in infos:
            if not is_safe_relative_path(info.filename):
                raise UploadValidationError(f"Unsafe path in archive rejected: {info.filename[:100]!r}")
            if _is_symlink(info):
                raise UploadValidationError(f"Symbolic links are not allowed in archives: {info.filename[:100]!r}")
            if info.flag_bits & 0x1:
                raise UploadValidationError("Encrypted archive entries are not supported")
            if info.file_size > 1024 * 1024 and info.compress_size > 0 and info.file_size / info.compress_size > s.max_compression_ratio:
                raise UploadValidationError("Suspicious compression ratio detected (possible archive bomb)")
            declared_total += info.file_size
        if declared_total > max_total * 4:
            raise UploadValidationError("Archive decompressed size is far above the allowed limit (possible archive bomb)")

        total = 0
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename
            if Path(name).suffix.lower() in ARCHIVE_EXTENSIONS:
                stats.skipped_nested_archives += 1
                continue
            if not is_allowed_file(name):
                stats.skipped_disallowed += 1
                continue
            if info.file_size > max_file:
                stats.skipped_too_large += 1
                continue
            target = safe_join(dest, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with zf.open(info) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(CHUNK)
                    if not chunk:
                        break
                    written += len(chunk)
                    total += len(chunk)
                    if written > max_file or written > info.file_size + 1024:
                        raise UploadValidationError("Archive entry larger than declared (possible archive bomb)")
                    if total > max_total:
                        raise UploadValidationError(f"Decompressed size exceeds {s.max_extracted_size_mb} MB limit")
                    out.write(chunk)
            os.chmod(target, 0o600)  # never executable
            stats.files_written += 1
            stats.bytes_written += written


async def ingest_uploads(files: list[UploadFile], workspace: Path) -> IngestStats:
    s = get_settings()
    budget = s.max_upload_size_mb * 1024 * 1024
    stats = IngestStats()
    if not files:
        raise UploadValidationError("No files were uploaded")
    if len(files) > 500:
        raise UploadValidationError("Too many files in one upload (max 500). Use a ZIP archive instead.")
    staging = workspace.parent / f"{workspace.name}_staging"
    staging.mkdir(mode=0o700, exist_ok=True)
    try:
        names_seen: set[str] = set()
        for up in files:
            name = sanitize_filename(up.filename or "")
            ext = Path(name).suffix.lower()
            if ext == ".zip":
                tmp = staging / f"upload_{len(names_seen)}.zip"
                budget -= await save_upload_stream(up, tmp, budget)
                extract_zip_safely(tmp, workspace, stats)
                tmp.unlink(missing_ok=True)
            elif ext in ARCHIVE_EXTENSIONS:
                raise UploadValidationError(f"Unsupported archive type '{ext}'. Only .zip archives are accepted.")
            elif is_allowed_file(name):
                if name in names_seen:
                    stem, suf = os.path.splitext(name)
                    name = f"{stem}_{len(names_seen)}{suf}"
                target = workspace / name
                n = await save_upload_stream(up, target, budget)
                budget -= n
                os.chmod(target, 0o600)
                stats.files_written += 1
                stats.bytes_written += n
            else:
                raise UploadValidationError(f"File type not supported: {name}")
            names_seen.add(name)
    finally:
        import shutil

        shutil.rmtree(staging, ignore_errors=True)
    if stats.files_written == 0:
        raise UploadValidationError("No supported source files were found in the upload")
    if stats.skipped_disallowed:
        stats.notes.append(f"{stats.skipped_disallowed} file(s) with unsupported extensions were ignored")
    if stats.skipped_nested_archives:
        stats.notes.append(f"{stats.skipped_nested_archives} nested archive(s) were not extracted")
    if stats.skipped_too_large:
        stats.notes.append(f"{stats.skipped_too_large} file(s) exceeded the per-file size limit")
    return stats


LANG_EXT = {"python": "py", "javascript": "js", "typescript": "ts"}


def write_pasted_code(code: str, language: str, workspace: Path) -> Path:
    s = get_settings()
    if not code.strip():
        raise UploadValidationError("Code is empty")
    if len(code) > s.max_paste_chars:
        raise UploadValidationError(f"Code exceeds {s.max_paste_chars} characters")
    ext = LANG_EXT.get(language)
    if not ext:
        raise UploadValidationError("Unsupported language")
    target = workspace / f"snippet.{ext}"
    target.write_text(code, encoding="utf-8")
    os.chmod(target, 0o600)
    return target
