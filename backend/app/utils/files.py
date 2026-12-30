"""File-system helpers shared by upload/GitHub ingestion and scanners."""
from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path

# Source/config files CodeGuardian will accept and scan. Nothing is ever executed.
ALLOWED_EXTENSIONS: frozenset[str] = frozenset({
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".java", ".go", ".rb", ".php", ".cs", ".kt", ".scala", ".rs", ".c", ".h", ".cpp", ".hpp",
    ".html", ".htm", ".vue", ".svelte",
    ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".properties",
    ".txt", ".md", ".sh", ".bash", ".sql", ".env", ".tf", ".dockerfile", ".lock",
})
ALLOWED_FILENAMES: frozenset[str] = frozenset({
    "dockerfile", "makefile", ".env", ".env.example", ".env.local", ".env.production",
    "requirements.txt", "pipfile", "pipfile.lock", "pyproject.toml", "setup.cfg",
    "package.json", "package-lock.json", "gemfile", "go.mod", ".gitignore", ".npmrc",
})
ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war"})

LANGUAGE_BY_EXT = {
    ".py": "Python", ".pyi": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
    ".cjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java", ".go": "Go",
    ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".kt": "Kotlin", ".rs": "Rust", ".c": "C", ".cpp": "C++",
    ".html": "HTML", ".vue": "Vue", ".sql": "SQL", ".sh": "Shell", ".tf": "Terraform",
}

SKIP_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next", ".tox", ".mypy_cache"})


def is_allowed_file(name: str) -> bool:
    base = os.path.basename(name).lower()
    if base in ALLOWED_FILENAMES:
        return True
    if base.startswith("requirements") and base.endswith(".txt"):
        return True
    return Path(base).suffix in ALLOWED_EXTENSIONS


def is_safe_relative_path(name: str) -> bool:
    """Reject absolute paths, drive letters, traversal and empty components (ZIP Slip protection)."""
    if not name or "\x00" in name:
        return False
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) > 1 and norm[1] == ":"):
        return False
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    return bool(parts) and all(p != ".." for p in parts)


def safe_join(root: Path, rel: str) -> Path:
    """Join and verify the resolved path stays inside root."""
    root_resolved = root.resolve()
    target = (root_resolved / rel.replace("\\", "/")).resolve()
    if target != root_resolved and root_resolved not in target.parents:
        raise ValueError("Path escapes workspace")
    return target


def make_workspace(prefix: str = "cg_scan_") -> Path:
    path = Path(tempfile.mkdtemp(prefix=prefix))
    os.chmod(path, stat.S_IRWXU)  # 0700 – only the current user
    return path


def secure_rmtree(path: Path | None) -> None:
    if path and path.exists():
        shutil.rmtree(path, ignore_errors=True)


def collect_source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_symlink() or not p.is_file():
                continue
            files.append(p)
    return files


def detect_languages(files: list[Path]) -> list[str]:
    counts: dict[str, int] = {}
    for f in files:
        lang = LANGUAGE_BY_EXT.get(f.suffix.lower())
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    return [k for k, _ in sorted(counts.items(), key=lambda kv: -kv[1])]


def read_lines(path: Path, max_bytes: int = 5 * 1024 * 1024) -> list[str]:
    try:
        if path.stat().st_size > max_bytes:
            return []
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
