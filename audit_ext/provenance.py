import platform
import subprocess
import sys
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version

import records
from audit_ext.common import EXT_ROOT, PROJECT_ROOT, safe_path, sha256_file


def implementation_fingerprint():
    names = {path.relative_to(PROJECT_ROOT).as_posix()
             for path in EXT_ROOT.rglob("*.py")
             if "evidence" not in path.relative_to(EXT_ROOT).parts}
    names.update(f"audit_ext/{name}" for name in ("precision_policy.json", "schemas.json", "semantic_policy.json")
                 if (EXT_ROOT / name).is_file())
    for directory in ("onchain/contracts", "onchain/scripts", "onchain/test"):
        folder = safe_path(PROJECT_ROOT, directory)
        names.update(path.relative_to(PROJECT_ROOT).as_posix() for path in folder.iterdir()
                     if path.suffix in {".ts", ".sol"} and path.is_file())
    names.update(("onchain/hardhat.config.ts", "onchain/package.json"))
    files = []
    digest = sha256()
    for name in sorted(names):
        path = safe_path(PROJECT_ROOT, name)
        blob = path.read_bytes()
        digest.update(name.encode("utf-8") + b"\0" + len(blob).to_bytes(8, "big") + blob)
        files.append({"path": name, "sha256": sha256(blob).hexdigest()})
    return {"sha256": digest.hexdigest(), "hash_input": "sorted relative filename, NUL, 8-byte big-endian byte length, raw bytes",
            "files": files, "excluded": ["audit_ext/evidence", "documentation", "dependencies", "secrets"]}


def report_provenance(arguments=None, module="audit_ext"):
    try:
        result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=10)
        revision = result.stdout.strip() if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        revision = None
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "invocation": [sys.executable, "-B", "-m", module, *(arguments if arguments is not None else sys.argv[1:])],
        "git_head": revision,
        "git_head_scope": "Reference only; implementation fingerprint includes uncommitted source bytes",
        "implementation": implementation_fingerprint(),
        "frozen_engine_sha256": records._fingerprint(PROJECT_ROOT, records.CODE_FILES),
        "precision_policy_sha256": sha256_file(EXT_ROOT / "precision_policy.json"),
        "environment": {"python": platform.python_version(), "platform": platform.platform(),
                        **{name: version(name) for name in ("numpy", "pandas", "pydantic", "web3")}},
        "independent_machine_execution": "not_verified",
    }
