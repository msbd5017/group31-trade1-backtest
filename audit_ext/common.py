import fnmatch
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path, PureWindowsPath

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXT_ROOT = Path(__file__).resolve().parent
STATUSES = {"pass", "fail", "error", "not_run", "not_verified"}
EXCLUDED_DIRECTORIES = {".git", "onchain/node_modules", "audit_ext"}
SECRET_PATTERNS = (".env*", "*keystore*", "*.key", "*.pem", "credentials.json", "secrets.json")


class InputFailure(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def finding(channel, object_id, field, status, code, required=True, **details):
    if status not in STATUSES:
        raise ValueError("Unknown finding status")
    return {
        "channel": channel, "object": str(object_id), "field": field,
        "status": status, "passed": status == "pass" if status in {"pass", "fail"} else None,
        "code": code, "required": required,
        "max_abs_error": None, "allowed_threshold": None, "first_failure": None,
        **details,
    }


def verdict(rows):
    required = [row for row in rows if row["required"]]
    if any(row["status"] == "error" for row in required):
        return "error"
    if any(row["status"] == "fail" for row in required):
        return "fail"
    if not required or any(row["status"] != "pass" for row in required):
        return "incomplete"
    return "pass"


def summarize(rows):
    channels = {}
    for name in sorted({row["channel"] for row in rows}):
        selected = [row for row in rows if row["channel"] == name]
        channels[name] = {
            "required_status": verdict(selected),
            "counts": {status: sum(row["status"] == status for row in selected) for status in sorted(STATUSES)},
        }
    required_status = verdict(rows)
    incomplete_scope = any(row["status"] in {"not_run", "not_verified"} for row in rows)
    overall = "local_checks_passed_with_unverified_scope" if required_status == "pass" and incomplete_scope else required_status
    return {"required_checks_status": required_status, "overall_status": overall, "channels": channels}


def exit_code(rows):
    return {"pass": 0, "fail": 1, "error": 2, "incomplete": 2}[verdict(rows)]


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_json(blob):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise InputFailure("DUPLICATE_JSON_KEY", f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    def constant(value):
        raise InputFailure("NONSTANDARD_JSON_NUMBER", f"Non-standard JSON number: {value}")

    try:
        return json.loads(blob.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except InputFailure:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise InputFailure("INVALID_JSON", str(exc)) from exc


def safe_path(root, relative):
    if not isinstance(relative, str) or not relative or "\\" in relative or "\x00" in relative:
        raise InputFailure("UNSAFE_PATH", "Expected a forward-slash relative path")
    parts = relative.split("/")
    if PureWindowsPath(relative).drive or relative.startswith("/") or any(part in {"", ".", ".."} for part in parts):
        raise InputFailure("UNSAFE_PATH", "Absolute, empty or traversal path component")
    if any(re.search(r'[<>:"|?*\x00-\x1f]', part) or part.endswith((".", " ")) or PureWindowsPath(part).is_reserved()
           or part.split(".", 1)[0].upper() in {"CONIN$", "CONOUT$"} for part in parts):
        raise InputFailure("UNSAFE_PATH", "Unsafe Windows path component")
    if any(fnmatch.fnmatch(part.lower(), pattern) for part in parts for pattern in SECRET_PATTERNS):
        raise InputFailure("SECRET_PATH_REFUSED", "Secret paths are outside the audit scope")
    base = Path(root).resolve()
    target = base
    for part in parts:
        target = target / part
        if target.is_symlink() or target.is_junction():
            raise InputFailure("UNSAFE_PATH", "Linked input paths are outside the audit scope")
    if not target.resolve().is_relative_to(base):
        raise InputFailure("UNSAFE_PATH", "Resolved path escapes the package")
    return target


def validate_identifier(value):
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value) is None:
        raise InputFailure("INVALID_RUN_ID", "Invalid run identifier")
    return value


def scratch_parent():
    value = os.environ.get("MSBD5017_AUDIT_TMP")
    parent = Path(value) if value else Path("D:/tmp" if os.name == "nt" else tempfile.gettempdir())
    if not parent.is_absolute() or not parent.is_dir():
        raise InputFailure("SCRATCH_PARENT_INVALID", "Scratch parent must be an existing absolute directory")
    if parent.is_symlink() or parent.is_junction():
        raise InputFailure("SCRATCH_PARENT_LINKED", "Scratch parent must not be a link")
    parent = parent.resolve()
    if os.name == "nt" and parent.drive.lower() != "d:":
        raise InputFailure("SCRATCH_DRIVE_REFUSED", "Windows scratch must remain on drive D")
    if parent.is_relative_to(PROJECT_ROOT) or PROJECT_ROOT.is_relative_to(parent):
        raise InputFailure("SCRATCH_PACKAGE_OVERLAP", "Scratch parent must be separate from the project package")
    return parent


def d_tempdir(prefix="msbd5017-audit-"):
    return tempfile.TemporaryDirectory(prefix=prefix, dir=scratch_parent())


def protected_snapshot(root):
    root = Path(root).resolve()
    files, excluded = {}, []
    for directory, dirs, names in os.walk(root):
        retained = []
        for name in sorted(dirs):
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            if relative in EXCLUDED_DIRECTORIES:
                continue
            if any(fnmatch.fnmatch(name.lower(), pattern) for pattern in SECRET_PATTERNS):
                excluded.append(relative + "/")
                continue
            if path.is_symlink() or path.is_junction():
                raise InputFailure("PROTECTED_SYMLINK", f"Unexpected protected linked directory: {relative}")
            retained.append(name)
        dirs[:] = retained
        for name in sorted(names):
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(name.lower(), pattern) for pattern in SECRET_PATTERNS):
                excluded.append(relative)
                continue
            if path.is_symlink() or path.is_junction():
                raise InputFailure("PROTECTED_SYMLINK", f"Unexpected protected linked file: {relative}")
            files[relative] = sha256_file(path)
    return {
        "schema": "msbd5017.audit_ext.protection.v1", "root": str(root),
        "excluded_directories": sorted(EXCLUDED_DIRECTORIES),
        "excluded_secret_paths": excluded, "files": files,
    }


def compare_snapshots(before, after):
    left, right = before["files"], after["files"]
    added = sorted(right.keys() - left.keys())
    missing = sorted(left.keys() - right.keys())
    changed = sorted(name for name in left.keys() & right.keys() if left[name] != right[name])
    return finding("protection", before["root"], "inventory", "fail" if added or missing or changed else "pass",
                   "PROTECTED_FILES_CHANGED" if added or missing or changed else "PROTECTED_FILES_UNCHANGED",
                   added=added, missing=missing, changed=changed, files_before=len(left), files_after=len(right),
                   excluded_directories_before=before.get("excluded_directories", []),
                   excluded_directories_after=after.get("excluded_directories", []),
                   excluded_secret_paths_before=before.get("excluded_secret_paths", []),
                   excluded_secret_paths_after=after.get("excluded_secret_paths", []))
