#!/usr/bin/env python3
"""Tests for local review trace validation helpers."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = ROOT / "scripts" / "validate-local-review-trace.py"


def load_validator():
    spec = importlib.util.spec_from_file_location("validate_local_review_trace", VALIDATOR_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load validate-local-review-trace.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ValidateLocalReviewTraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.validator = load_validator()

    def test_python_entrypoint_source_file_is_the_script(self) -> None:
        self.assertEqual(
            self.validator._entrypoint_source_file("python3 /tmp/billing_agent.py --tenant acme"),
            "/tmp/billing_agent.py",
        )

    def test_node_entrypoint_source_file_is_the_script(self) -> None:
        self.assertEqual(
            self.validator._entrypoint_source_file("node ./agents/review-agent.js"),
            "./agents/review-agent.js",
        )

    def test_python_module_entrypoint_is_explicit(self) -> None:
        self.assertEqual(
            self.validator._entrypoint_source_file("python3 -m acme.billing_agent --review"),
            "python3 module acme.billing_agent",
        )

    def test_redacted_secret_argument_does_not_become_source(self) -> None:
        redacted = self.validator._redact_entrypoint("python3 agent.py --api-key super-secret")

        self.assertEqual(redacted, "python3 agent.py --api-key [redacted]")
        self.assertEqual(self.validator._entrypoint_source_file(redacted), "agent.py")

    def test_go_run_source_points_to_package(self) -> None:
        self.assertEqual(
            self.validator._entrypoint_source_file("go run ./cmd/invoice-agent --tenant acme"),
            "./cmd/invoice-agent",
        )

    def test_quality_reports_destination_observed_data_classes(self) -> None:
        quality = self.validator._quality({
            "spans": [
                {
                    "component_type": "model_call",
                    "destination_id": "invoice_llm",
                    "data_classes": ["model_output"],
                }
            ],
            "destinations": [
                {
                    "id": "invoice_llm",
                    "observed_data_classes": ["email", "invoice_amount", "invoice_id"],
                }
            ],
        })

        self.assertTrue(quality["valid"])
        self.assertEqual(
            quality["data_classes"],
            ["email", "invoice_amount", "invoice_id", "model_output"],
        )


if __name__ == "__main__":
    unittest.main()
