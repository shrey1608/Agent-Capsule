#!/usr/bin/env python3
"""Write a hash-verified resolved-backlog receipt for founder feedback fixes."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip()).lower()


def normalize_sha256(value: str) -> str:
    normalized = normalize(value)
    if not normalized:
        return ""
    if not normalized.startswith("sha256:"):
        normalized = "sha256:" + normalized
    return normalized if re.fullmatch(r"sha256:[0-9a-f]{64}", normalized) else ""


def sha256_file(path: Path) -> str:
    return "sha256:%s" % hashlib.sha256(path.read_bytes()).hexdigest()


def sidecar_digest(path: Path) -> str:
    sidecar = path.with_suffix(path.suffix + ".sha256")
    if not sidecar.exists():
        raise SystemExit("Verification artifact sidecar is missing: %s" % sidecar)
    tokens = sidecar.read_text(encoding="utf-8").split()
    if not tokens:
        raise SystemExit("Verification artifact sidecar is empty: %s" % sidecar)
    digest = normalize_sha256(tokens[0])
    if not digest:
        raise SystemExit("Verification artifact sidecar is malformed: %s" % sidecar)
    return digest


def load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit("%s is not valid JSON: %s" % (label, exc)) from exc
    if not isinstance(payload, dict):
        raise SystemExit("%s must contain a JSON object" % label)
    return payload


def load_fix_backlog(path: Path) -> dict[str, Any]:
    payload = load_json(path, "Fix backlog")
    if payload.get("backlog_type") != "agent_capsule.founder_feedback_fix_backlog":
        raise SystemExit("Fix backlog must have type agent_capsule.founder_feedback_fix_backlog")
    if payload.get("backlog_version") != 1:
        raise SystemExit("Fix backlog version must be 1")
    items = payload.get("items")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        raise SystemExit("Fix backlog items must be a list of objects")
    return payload


def load_resolved_backlog(path: Path | None) -> dict[str, Any]:
    if path is None or not path.exists():
        return {
            "backlog_type": "agent_capsule.founder_feedback_resolved_backlog",
            "backlog_version": 1,
            "items": [],
        }
    payload = load_json(path, "Resolved backlog")
    if payload.get("backlog_type") != "agent_capsule.founder_feedback_resolved_backlog":
        raise SystemExit("Resolved backlog must have type agent_capsule.founder_feedback_resolved_backlog")
    if payload.get("backlog_version") != 1:
        raise SystemExit("Resolved backlog version must be 1")
    if not isinstance(payload.get("items"), list):
        raise SystemExit("Resolved backlog items must be a list")
    return payload


def find_backlog_item(fix_backlog: dict[str, Any], *, backlog_item_id: str | None, theme: str | None) -> dict[str, Any]:
    items = fix_backlog["items"]
    matches: list[dict[str, Any]] = []
    if backlog_item_id:
        matches = [item for item in items if str(item.get("id") or "") == backlog_item_id]
    elif theme:
        normalized_theme = normalize(theme)
        matches = [item for item in items if normalize(str(item.get("theme") or "")) == normalized_theme]
    else:
        raise SystemExit("Provide --backlog-item-id or --theme")
    if len(matches) != 1:
        selector = backlog_item_id if backlog_item_id else theme
        raise SystemExit("Expected exactly one fix backlog item for %r, found %s" % (selector, len(matches)))
    return matches[0]


def portable_relative_path(path_value: str, field: str) -> str:
    if not path_value:
        raise SystemExit("%s is required" % field)
    path = Path(path_value)
    if path.is_absolute():
        raise SystemExit("%s must be a portable path relative to --artifact-root, not absolute: %s" % (field, path_value))
    normalized = path_value.replace("\\", "/").strip()
    if normalized.startswith("../") or "/../" in normalized or normalized in {"", ".", ".."}:
        raise SystemExit("%s must not contain parent-directory traversal: %s" % (field, path_value))
    return normalized


def default_output_for(fix_backlog: Path) -> Path:
    name = fix_backlog.name
    if name.endswith("-fix-backlog.json"):
        return fix_backlog.with_name(name[: -len("-fix-backlog.json")] + "-resolved-backlog.json")
    return fix_backlog.with_name(fix_backlog.stem + "-resolved-backlog.json")


def write_resolution(
    *,
    fix_backlog_path: Path,
    output_path: Path,
    artifact_root: Path,
    backlog_item_id: str | None,
    theme: str | None,
    resolution_summary: str,
    verification_command: str,
    verification_artifact_path: str,
) -> dict[str, Any]:
    if len(resolution_summary.strip()) < 12:
        raise SystemExit("--resolution-summary must be substantive")
    if len(verification_command.strip()) < 8:
        raise SystemExit("--verification-command must be substantive")

    fix_backlog = load_fix_backlog(fix_backlog_path)
    item = find_backlog_item(fix_backlog, backlog_item_id=backlog_item_id, theme=theme)
    artifact_ref = portable_relative_path(verification_artifact_path, "verification_artifact_path")
    artifact_path = artifact_root / artifact_ref
    if not artifact_path.exists() or not artifact_path.is_file():
        raise SystemExit("Verification artifact does not exist: %s" % artifact_path)
    artifact_sha = sha256_file(artifact_path)
    sidecar_sha = sidecar_digest(artifact_path)
    if not secrets.compare_digest(artifact_sha, sidecar_sha):
        raise SystemExit("Verification artifact sidecar hash does not match: %s" % artifact_path)

    resolved = load_resolved_backlog(output_path)
    new_item = {
        "backlog_item_id": item["id"],
        "theme": item["theme"],
        "theme_fingerprint": item["theme_fingerprint"],
        "source_feedback_digest": item["source_feedback_digest"],
        "status": "closed",
        "resolution_summary": resolution_summary.strip(),
        "verification_command": verification_command.strip(),
        "verification_artifact_path": artifact_ref,
        "verification_artifact_sha256": artifact_sha,
        "verification_artifact_sidecar_path": artifact_ref + ".sha256",
    }
    remaining_items = [
        existing
        for existing in resolved.get("items", [])
        if not (
            isinstance(existing, dict)
            and (
                existing.get("backlog_item_id") == new_item["backlog_item_id"]
                or normalize(str(existing.get("theme") or "")) == normalize(str(new_item["theme"]))
            )
        )
    ]
    payload = {
        "backlog_type": "agent_capsule.founder_feedback_resolved_backlog",
        "backlog_version": 1,
        "generated_at": now_iso(),
        "source_fix_backlog": fix_backlog_path.as_posix(),
        "artifact_root": artifact_root.as_posix(),
        "items": [*remaining_items, new_item],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {
        "receipt_type": "agent_capsule.founder_feedback_resolved_backlog_write",
        "receipt_version": 1,
        "generated_at": now_iso(),
        "status": "written",
        "output": output_path.as_posix(),
        "resolved_item": new_item,
        "next_command": "bash scripts/score-founder-review-batch.sh --resolved-backlog %s --verify-backlog-fixes" % output_path.as_posix(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write a hash-verified founder feedback resolved-backlog receipt.")
    parser.add_argument("--fix-backlog", required=True, help="Generated agent_capsule.founder_feedback_fix_backlog JSON.")
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--backlog-item-id", help="Fix backlog item id to close.")
    selector.add_argument("--theme", help="Exact repeated issue theme text to close.")
    parser.add_argument("--resolution-summary", required=True, help="What changed to resolve the repeated issue.")
    parser.add_argument("--verification-command", required=True, help="Command used to verify the fix.")
    parser.add_argument("--verification-artifact-path", required=True, help="Relative path to a verification artifact with a .sha256 sidecar.")
    parser.add_argument("--artifact-root", default=".", help="Root for resolving the verification artifact path.")
    parser.add_argument("--output", help="Resolved backlog output path. Defaults next to the fix backlog.")
    parser.add_argument("--json", action="store_true", help="Print machine-readable write receipt.")
    args = parser.parse_args(argv)

    fix_backlog = Path(args.fix_backlog)
    output = Path(args.output) if args.output else default_output_for(fix_backlog)
    receipt = write_resolution(
        fix_backlog_path=fix_backlog,
        output_path=output,
        artifact_root=Path(args.artifact_root),
        backlog_item_id=args.backlog_item_id,
        theme=args.theme,
        resolution_summary=args.resolution_summary,
        verification_command=args.verification_command,
        verification_artifact_path=args.verification_artifact_path,
    )
    if args.json:
        print(json.dumps(receipt, indent=2, sort_keys=True))
    else:
        print("Founder feedback resolved-backlog receipt updated.")
        print("Output: %s" % receipt["output"])
        print("Closed: %s" % receipt["resolved_item"]["backlog_item_id"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
