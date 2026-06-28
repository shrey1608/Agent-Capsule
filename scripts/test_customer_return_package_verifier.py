#!/usr/bin/env python3
"""Tests for evidence-only customer return package verification."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VERIFY_SCRIPT = ROOT / "scripts" / "verify-customer-return-package.py"
ARTIFACT_KINDS = [
    "evidence_package",
    "policy_patch",
    "customer_report",
    "trace_claim",
    "gateway_claim",
    "enterprise_trust_record",
]


class CustomerReturnPackageVerifierTests(unittest.TestCase):
    def test_verifies_customer_return_zip_and_writes_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = write_customer_return_zip(root)
            receipt = root / "receipt.json"

            result = run_verify([
                str(package),
                "--receipt-output",
                str(receipt),
                "--json",
            ])

            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["receipt_type"], "agent_capsule.customer_return_package_verification")
            self.assertEqual(payload["status"], "verified_customer_return_package")
            self.assertEqual(payload["manifest"]["package_id"], "evidence_pkg_001")
            self.assertEqual(payload["manifest"]["review_session"]["review_session_id"], "session-001")
            self.assertEqual({item["kind"] for item in payload["artifacts"]}, set(ARTIFACT_KINDS))
            self.assertTrue(payload["checks"]["artifact_hashes_verified"])
            self.assertEqual(json.loads(receipt.read_text(encoding="utf-8"))["zip"]["sha256"], payload["zip"]["sha256"])

    def test_rejects_outer_sidecar_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = write_customer_return_zip(root)
            package.with_suffix(package.suffix + ".sha256").write_text("sha256:%s  bad.zip\n" % ("0" * 64), encoding="utf-8")

            result = run_verify([str(package)])

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("sidecar hash mismatch", result.stderr)

    def test_rejects_artifact_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = write_customer_return_zip(root, tamper_kind="evidence_package")

            result = run_verify([str(package)])

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("evidence_package artifact hash mismatch", result.stderr)

    def test_rejects_private_review_link_in_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = write_customer_return_zip(
                root,
                content_overrides={
                    "customer_report": b'{"url":"http://127.0.0.1:3021/?jwt=secret-token"}\n',
                },
            )

            result = run_verify([str(package)])

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("private review link or JWT query parameter", result.stderr)

    def test_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = root / "bad.customer-return.zip"
            with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("agent-capsule-customer-return-evidence-pkg-001/../RETURN_MANIFEST.json", "{}")
            write_zip_sidecar(package)

            result = run_verify([str(package)])

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsafe path segment", result.stderr)

    def test_rejects_missing_required_artifact_kind(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package = write_customer_return_zip(root, omitted_kind="gateway_claim")

            result = run_verify([str(package)])

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing=['gateway_claim']", result.stderr)


def run_verify(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["python3", str(VERIFY_SCRIPT), *args],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def sha256(data: bytes) -> str:
    return "sha256:%s" % hashlib.sha256(data).hexdigest()


def write_zip_sidecar(path: Path) -> None:
    path.with_suffix(path.suffix + ".sha256").write_text("%s  %s\n" % (sha256(path.read_bytes()), path.name), encoding="utf-8")


def write_customer_return_zip(
    root: Path,
    *,
    content_overrides: dict[str, bytes] | None = None,
    tamper_kind: str | None = None,
    omitted_kind: str | None = None,
) -> Path:
    output = root / "evidence_pkg_001.customer-return.zip"
    package_root = "agent-capsule-customer-return-evidence-pkg-001"
    artifacts: list[dict[str, object]] = []
    content_overrides = content_overrides or {}

    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for kind in ARTIFACT_KINDS:
            if kind == omitted_kind:
                continue
            package_path = "%s/evidence_pkg_001.%s" % (kind, "yaml" if kind == "policy_patch" else "json")
            if kind.endswith("_claim"):
                package_path = "%s/evidence_pkg_001.%s.jwt" % (kind, kind.replace("_claim", "-claim"))
            data = content_overrides.get(kind) or json.dumps({
                "kind": kind,
                "package_id": "evidence_pkg_001",
                "review_session_id": "session-001",
            }, sort_keys=True).encode("utf-8") + b"\n"
            manifest_digest = sha256(data if kind != tamper_kind else b"original-data\n")
            sidecar_data = ("%s  %s\n" % (sha256(data), Path(package_path).name)).encode("utf-8")
            sidecar_path = "%s.sha256" % package_path
            artifacts.append({
                "kind": kind,
                "relative_path": ".agent-capsule/review-sessions/session-001/%s" % package_path,
                "sidecar_relative_path": ".agent-capsule/review-sessions/session-001/%s" % sidecar_path,
                "package_path": package_path,
                "sidecar_package_path": sidecar_path,
                "sha256": manifest_digest,
                "sidecar_sha256": sha256(sidecar_data),
                "hash_verified": True,
            })
            archive.writestr("%s/%s" % (package_root, package_path), data)
            archive.writestr("%s/%s" % (package_root, sidecar_path), sidecar_data)

        manifest = {
            "return_type": "agent_capsule.customer_return_package",
            "return_version": 1,
            "created_at": "2026-06-28T00:00:00Z",
            "package_id": "evidence_pkg_001",
            "review_session": {
                "review_session_id": "session-001",
                "trace_id": "trace-001",
            },
            "send_only": [
                ".agent-capsule/customer-return-packages/evidence_pkg_001.customer-return.zip",
                ".agent-capsule/customer-return-packages/evidence_pkg_001.customer-return.zip.sha256",
            ],
            "do_not_send": [
                "private review links",
                "review access JWTs or bearer tokens",
                "raw .agent-capsule review-session directories",
                "encrypted payload sidecars",
                "local service logs",
                "private keys or signing secrets",
            ],
            "verification": {
                "all_artifact_hashes_verified": True,
                "plaintext_payloads_excluded": True,
                "verifier_claim_artifacts_do_not_grant_console_access": True,
            },
            "artifacts": artifacts,
        }
        archive.writestr(
            "%s/RETURN_MANIFEST.json" % package_root,
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        )
    write_zip_sidecar(output)
    return output


if __name__ == "__main__":
    unittest.main()
