#!/usr/bin/env python3
"""Tests for public founder/customer review wrapper behavior."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PREFLIGHT_LOCAL_REVIEW = ROOT / "scripts" / "preflight-local-review.sh"
CUSTOMER_PILOT_DOCTOR = ROOT / "scripts" / "customer-pilot-doctor.sh"
START_LOCAL_REVIEW = ROOT / "scripts" / "start-local-review.sh"
START_LOCAL_EVALUATION = ROOT / "scripts" / "start-local-evaluation.sh"
PREPARE_FOUNDER_HANDOFF = ROOT / "scripts" / "prepare-founder-handoff.sh"
CREATE_FOUNDER_HANDOFF_PACKET = ROOT / "scripts" / "create-founder-handoff-packet.py"
FOUNDER_CLONE_TO_PROOF = ROOT / "scripts" / "founder-clone-to-proof-check.sh"
SEND_FOUNDER_REVIEW = ROOT / "scripts" / "send-founder-review.sh"
SEND_FOUNDER_REVIEW_BATCH = ROOT / "scripts" / "send-founder-review-batch.sh"
SEND_CUSTOMER_PILOT_REVIEW = ROOT / "scripts" / "send-customer-pilot-review.sh"
SEND_CUSTOMER_PILOT_BATCH = ROOT / "scripts" / "send-customer-pilot-batch.sh"
CLIENT_READINESS_CHECK = ROOT / "scripts" / "client-readiness-check.sh"
VERIFY_REAL_AGENT_REVIEW = ROOT / "scripts" / "verify-real-agent-review.sh"
ENTERPRISE_PILOT_CHECK = ROOT / "scripts" / "enterprise-pilot-check.sh"


def supported_python() -> str:
    candidates = [
        os.environ.get("AGENT_CAPSULE_TEST_PYTHON"),
        sys.executable,
        "python3.13",
        "python3.12",
        "python3.11",
        "python3.10",
    ]
    for candidate in candidates:
        if not candidate:
            continue
        executable = shutil.which(candidate)
        if executable is None and Path(candidate).exists():
            executable = candidate
        if executable is None:
            continue
        result = subprocess.run(
            [executable, "-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if result.returncode == 0:
            return executable
    return sys.executable


SUPPORTED_PYTHON = supported_python()


def shell_env(env: dict[str, str] | None = None) -> dict[str, str]:
    command_env = {**os.environ, "AGENT_CAPSULE_PYTHON": SUPPORTED_PYTHON}
    if env is not None:
        command_env.update(env)
    return command_env


class PublicReviewWrapperTests(unittest.TestCase):
    def test_preflight_writes_safe_machine_readable_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "preflight-receipt.json"
            result = run_preflight(
                ["--receipt-output", str(receipt)],
                env={"AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD": "1"},
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Local review preflight passed", result.stdout)
            self.assertIn("Preflight receipt:", result.stdout)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.local_review_preflight_receipt")
            self.assertEqual(payload["status"], "passed")
            self.assertEqual(payload["gate"], "scripts/preflight-local-review.sh")
            self.assertEqual(payload["console"]["build_status"], "skipped_by_operator_override")
            self.assertEqual(payload["next_command"], "bash scripts/start-local-review.sh -- <real-agent-command>")
            self.assertFalse(payload["privacy"]["contains_jwt"])
            self.assertFalse(payload["privacy"]["contains_private_review_link"])
            self.assertFalse(payload["privacy"]["contains_raw_payloads"])
            self.assertFalse(payload["privacy"]["contains_bridge_logs"])

    def test_preflight_validates_real_command_from_external_app_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_root = Path(tmp) / "customer-app"
            app_root.mkdir()
            receipt = Path(tmp) / "preflight-receipt.json"
            (app_root / "package.json").write_text(
                json.dumps({"scripts": {"agent": "node dist/agent.js"}}),
                encoding="utf-8",
            )

            result = run_preflight(
                ["--receipt-output", str(receipt), "--", "npm", "run", "agent"],
                cwd=app_root,
                env={"AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD": "1"},
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("real agent command preflight passed from", result.stdout)
            self.assertIn(str(app_root.resolve()), result.stdout)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "passed")
            self.assertEqual(payload["agent_command_preflight"]["status"], "passed")
            self.assertEqual(payload["agent_command_preflight"]["working_directory"], str(app_root.resolve()))
            self.assertFalse(payload["agent_command_preflight"]["ran_agent"])
            self.assertFalse(payload["agent_command_preflight"]["contains_command_argv"])
            self.assertNotIn("npm", json.dumps(payload))
            self.assertEqual(
                payload["next_command"],
                f'bash "{ROOT / "scripts" / "start-local-review.sh"}" -- <real-agent-command>',
            )

    def test_preflight_rejects_missing_npm_script_from_external_app_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_root = Path(tmp) / "customer-app"
            app_root.mkdir()
            receipt = Path(tmp) / "preflight-receipt.json"
            (app_root / "package.json").write_text(
                json.dumps({"scripts": {"other": "node dist/agent.js"}}),
                encoding="utf-8",
            )

            result = run_preflight(
                ["--receipt-output", str(receipt), "--", "npm", "run", "agent"],
                cwd=app_root,
                env={"AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD": "1"},
            )

            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("package.json does not define npm script: agent", result.stderr)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "failed")
            self.assertEqual(payload["agent_command_preflight"]["status"], "failed")
            self.assertEqual(
                payload["agent_command_preflight"]["issue"],
                "package.json does not define npm script: agent",
            )

    def test_preflight_rejects_demo_command_before_running_agent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "preflight-receipt.json"
            result = run_preflight(
                ["--receipt-output", str(receipt), "--", "python3", "demo_agent.py"],
                env={"AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD": "1"},
            )

            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("Real agent command failed real-agent handoff validation", result.stderr)
            self.assertIn("requires a real agent command", result.stderr)
            self.assertNotIn("Local review preflight passed", result.stdout)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "failed")
            self.assertEqual(payload["agent_command_preflight"]["status"], "failed")
            self.assertFalse(payload["agent_command_preflight"]["ran_agent"])
            self.assertFalse(payload["agent_command_preflight"]["contains_command_argv"])

    def test_customer_pilot_doctor_help_is_customer_facing(self) -> None:
        result = run_customer_pilot_doctor(["--help"])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("customer-pilot-doctor.sh", result.stdout)
        self.assertIn("customer setup doctor", result.stdout)
        self.assertIn("agent_capsule.customer_pilot_doctor_receipt", result.stdout)
        self.assertIn("does not run the agent", result.stdout)

    def test_customer_pilot_doctor_requires_real_command(self) -> None:
        result = run_customer_pilot_doctor([])

        self.assertEqual(result.returncode, 2)
        self.assertIn("Missing real agent command after --", result.stderr)

    def test_customer_pilot_doctor_writes_safe_ready_receipt_for_external_app(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_root = root / "customer-app"
            app_root.mkdir()
            doctor_receipt = root / "doctor.json"
            preflight_receipt = root / "preflight.json"
            (app_root / "package.json").write_text(
                json.dumps({"scripts": {"agent": "node dist/agent.js"}}),
                encoding="utf-8",
            )

            result = run_customer_pilot_doctor(
                [
                    "--receipt-output",
                    str(doctor_receipt),
                    "--preflight-receipt-output",
                    str(preflight_receipt),
                    "--",
                    "npm",
                    "run",
                    "agent",
                ],
                cwd=app_root,
                env={"AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD": "1"},
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Customer pilot doctor passed", result.stdout)
            self.assertIn("No hosted login or canned workspace", result.stdout)
            self.assertTrue(preflight_receipt.exists())
            payload = json.loads(doctor_receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.customer_pilot_doctor_receipt")
            self.assertEqual(payload["status"], "ready_to_start")
            self.assertEqual(payload["preflight_receipt"], str(preflight_receipt))
            self.assertEqual(payload["preflight"]["status"], "passed")
            self.assertEqual(payload["preflight"]["agent_command_preflight"]["status"], "passed")
            self.assertEqual(payload["preflight"]["agent_command_preflight"]["working_directory"], str(app_root.resolve()))
            self.assertFalse(payload["preflight"]["agent_command_preflight"]["ran_agent"])
            self.assertFalse(payload["preflight"]["agent_command_preflight"]["contains_command_argv"])
            self.assertFalse(payload["privacy"]["contains_jwt"])
            self.assertFalse(payload["privacy"]["contains_private_review_link"])
            self.assertFalse(payload["privacy"]["contains_raw_payloads"])
            self.assertFalse(payload["privacy"]["contains_bridge_logs"])
            self.assertFalse(payload["privacy"]["contains_command_argv"])
            self.assertFalse(payload["privacy"]["ran_agent"])
            self.assertFalse(payload["customer_path"]["hosted_login_required"])
            self.assertFalse(payload["customer_path"]["canned_workspace_allowed"])
            self.assertIn("start-local-review.sh", payload["next_command"])
            self.assertNotIn("npm", json.dumps(payload))

    def test_customer_pilot_doctor_rejects_demo_command_and_writes_failed_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            doctor_receipt = root / "doctor.json"
            preflight_receipt = root / "preflight.json"

            result = run_customer_pilot_doctor(
                [
                    "--receipt-output",
                    str(doctor_receipt),
                    "--preflight-receipt-output",
                    str(preflight_receipt),
                    "--",
                    "python3",
                    "demo_agent.py",
                ],
                env={"AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD": "1"},
            )

            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("Customer pilot doctor failed", result.stderr)
            payload = json.loads(doctor_receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.customer_pilot_doctor_receipt")
            self.assertEqual(payload["status"], "failed")
            self.assertIn("preflight exited with status 2", payload["failure_reasons"])
            self.assertEqual(payload["preflight"]["agent_command_preflight"]["status"], "failed")
            self.assertIsNone(payload["next_command"])
            self.assertFalse(payload["privacy"]["ran_agent"])

    def test_rejects_first_position_example_flag(self) -> None:
        result = run_start_local_review(["--example"])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)
        self.assertIn("start-source-checkout-example.sh", result.stderr)

    def test_start_local_review_help_explains_real_agent_path(self) -> None:
        result = run_start_local_review(["--help"])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("bash scripts/start-local-review.sh -- <real-agent-command>", result.stdout)
        self.assertIn("customer pilot doctor", result.stdout)
        self.assertIn("This command never starts the bundled source-checkout example", result.stdout)
        self.assertIn("jwt=...", result.stdout)
        self.assertIn("raw session-token auth is off by default", result.stdout)

    def test_start_local_review_rejects_missing_command(self) -> None:
        result = run_start_local_review(["--"])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Missing real agent command", result.stderr)
        self.assertIn("start-source-checkout-example.sh", result.stderr)

    def test_start_local_review_accepts_real_command_and_forwards_separator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_root = root / "customer-app"
            app_root.mkdir()
            fake_start = root / "start-local-evaluation.sh"
            argv_file = root / "argv.json"
            doctor_receipt = root / "doctor.json"
            preflight_receipt = root / "preflight.json"
            (app_root / "billing_agent.py").write_text("print('not run by doctor')\n", encoding="utf-8")
            fake_start.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "Path(os.environ['FAKE_START_ARGV']).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
                encoding="utf-8",
            )
            fake_start.chmod(0o755)

            result = run_start_local_review(
                ["--", "python3", "billing_agent.py"],
                cwd=app_root,
                env={
                    "AGENT_CAPSULE_START_LOCAL_EVALUATION": str(fake_start),
                    "AGENT_CAPSULE_CUSTOMER_PILOT_DOCTOR_RECEIPT": str(doctor_receipt),
                    "AGENT_CAPSULE_PREFLIGHT_RECEIPT": str(preflight_receipt),
                    "AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD": "1",
                    "FAKE_START_ARGV": str(argv_file),
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Customer pilot doctor passed", result.stdout)
            doctor_payload = json.loads(doctor_receipt.read_text(encoding="utf-8"))
            preflight_payload = json.loads(preflight_receipt.read_text(encoding="utf-8"))
            self.assertEqual(doctor_payload["receipt_type"], "agent_capsule.customer_pilot_doctor_receipt")
            self.assertEqual(doctor_payload["status"], "ready_to_start")
            self.assertEqual(doctor_payload["preflight_receipt"], str(preflight_receipt))
            self.assertEqual(doctor_payload["preflight"]["agent_command_preflight"]["working_directory"], str(app_root.resolve()))
            self.assertFalse(doctor_payload["privacy"]["ran_agent"])
            self.assertFalse(doctor_payload["privacy"]["contains_command_argv"])
            self.assertEqual(preflight_payload["agent_command_preflight"]["status"], "passed")
            self.assertEqual(json.loads(argv_file.read_text(encoding="utf-8")), ["--", "python3", "billing_agent.py"])

    def test_start_local_review_allows_legitimate_substring_words(self) -> None:
        allowed_commands = [
            ["--", "python3", "demographics_agent.py"],
            ["--", "python3", "customer_sampled_metrics.py"],
            ["--", "python3", "mocking_service.py"],
            ["--", "python3", "latest_agent.py"],
            ["--", "python3", "device_workflow.py"],
            ["--", "python3", "contest_router.py"],
        ]
        for command in allowed_commands:
            with self.subTest(command=command), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                app_root = root / "customer-app"
                app_root.mkdir()
                fake_start = root / "start-local-evaluation.sh"
                argv_file = root / "argv.json"
                doctor_receipt = root / "doctor.json"
                preflight_receipt = root / "preflight.json"
                (app_root / command[2]).write_text("print('not run by doctor')\n", encoding="utf-8")
                fake_start.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "from pathlib import Path\n"
                    "Path(os.environ['FAKE_START_ARGV']).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
                    encoding="utf-8",
                )
                fake_start.chmod(0o755)

                result = run_start_local_review(
                    command,
                    cwd=app_root,
                    env={
                        "AGENT_CAPSULE_START_LOCAL_EVALUATION": str(fake_start),
                        "AGENT_CAPSULE_CUSTOMER_PILOT_DOCTOR_RECEIPT": str(doctor_receipt),
                        "AGENT_CAPSULE_PREFLIGHT_RECEIPT": str(preflight_receipt),
                        "AGENT_CAPSULE_PREFLIGHT_SKIP_CONSOLE_BUILD": "1",
                        "FAKE_START_ARGV": str(argv_file),
                    },
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(doctor_receipt.read_text(encoding="utf-8"))["status"], "ready_to_start")
                self.assertEqual(json.loads(argv_file.read_text(encoding="utf-8")), command)

    def test_start_local_evaluation_preserves_external_app_workdir(self) -> None:
        script = START_LOCAL_EVALUATION.read_text(encoding="utf-8")

        self.assertIn('caller_cwd="$(pwd -P)"', script)
        self.assertIn('agent_workdir="$caller_cwd"', script)
        self.assertIn('cd "$agent_workdir"', script)
        self.assertIn("Agent command working directory:", script)
        self.assertIn("Agent command exited with status", script)

    def test_send_readiness_flow_preserves_external_app_workdir_contract(self) -> None:
        for script_path in [
            CLIENT_READINESS_CHECK,
            PREPARE_FOUNDER_HANDOFF,
            SEND_FOUNDER_REVIEW,
            SEND_FOUNDER_REVIEW_BATCH,
            VERIFY_REAL_AGENT_REVIEW,
        ]:
            with self.subTest(script=script_path.name):
                script = script_path.read_text(encoding="utf-8")
                self.assertIn('caller_cwd="$(pwd -P)"', script)
                self.assertIn('agent_workdir="${AGENT_CAPSULE_AGENT_WORKDIR:-$caller_cwd}"', script)
                self.assertIn("Agent command working directory:", script)
        verify_script = VERIFY_REAL_AGENT_REVIEW.read_text(encoding="utf-8")
        self.assertIn('cd "$agent_workdir"', verify_script)
        self.assertIn('"$python_bin" -m agent_capsule_cli run --mode observe', verify_script)
        for script_path in [CLIENT_READINESS_CHECK, PREPARE_FOUNDER_HANDOFF, SEND_FOUNDER_REVIEW, SEND_FOUNDER_REVIEW_BATCH]:
            self.assertIn('AGENT_CAPSULE_AGENT_WORKDIR="$agent_workdir"', script_path.read_text(encoding="utf-8"))

    def test_start_local_evaluation_runs_real_command_from_external_app_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_root = root / "customer-app"
            tools = root / "tools"
            app_root.mkdir()
            tools.mkdir()
            cwd_file = root / "agent-cwd.txt"
            state_file = root / "trace-state.txt"
            fake_python = tools / "python3"
            agent_script = app_root / "run-agent.sh"

            agent_script.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "pwd > \"$AGENT_CWD_FILE\"\n",
                encoding="utf-8",
            )
            agent_script.chmod(0o755)

            fake_python.write_text(
                f"#!{sys.executable}\n"
                "import json\n"
                "import os\n"
                "import subprocess\n"
                "import sys\n"
                "from pathlib import Path\n"
                "\n"
                "args = sys.argv[1:]\n"
                "state = Path(os.environ['FAKE_TRACE_STATE'])\n"
                "if args[:1] == ['-c']:\n"
                "    raise SystemExit(0)\n"
                "if args[:2] == ['-', '--evaluation-token-expires-at']:\n"
                "    print(json.loads(Path(args[2]).read_text(encoding='utf-8')).get('evaluation_token_expires_at', ''))\n"
                "    raise SystemExit(0)\n"
                "if args[:1] == ['-']:\n"
                "    if len(args) > 1 and Path(args[1]).exists():\n"
                "        print(json.loads(Path(args[1]).read_text(encoding='utf-8')).get('url', ''))\n"
                "    elif len(args) > 1 and args[1].isdigit():\n"
                "        print(args[1])\n"
                "    else:\n"
                "        print('20260101T000000Z-test')\n"
                "    raise SystemExit(0)\n"
                "if len(args) >= 4 and args[:3] == ['-m', 'agent_capsule_cli', 'trace']:\n"
                "    count = int(state.read_text(encoding='utf-8')) if state.exists() else 0\n"
                "    state.write_text(str(count + 1), encoding='utf-8')\n"
                "    traces = [] if count == 0 else [{'trace_id': 'trc_external_app_001', 'run_id': 'run_external_app_001', 'span_count': 1, 'created_at': '2026-01-01T00:00:00Z'}]\n"
                "    print(json.dumps({'traces': traces}))\n"
                "    raise SystemExit(0)\n"
                "if len(args) >= 3 and args[:3] == ['-m', 'agent_capsule_cli', 'run']:\n"
                "    command = args[args.index('--') + 1:]\n"
                "    raise SystemExit(subprocess.run(command).returncode)\n"
                "if len(args) >= 3 and args[:3] == ['-m', 'agent_capsule_cli', 'view']:\n"
                "    view_args_file = os.environ.get('FAKE_VIEW_ARGS_FILE')\n"
                "    if view_args_file:\n"
                "        Path(view_args_file).write_text(json.dumps(args), encoding='utf-8')\n"
                "    print(json.dumps({'ok': True, 'url': 'http://127.0.0.1:3999/?bridge=http%3A%2F%2F127.0.0.1%3A3847&jwt=test.jwt.value', 'evaluation_token_expires_at': '2026-01-01T02:00:00Z'}))\n"
                "    raise SystemExit(0)\n"
                "if args and args[0].endswith('validate-local-review-trace.py'):\n"
                "    raise SystemExit(0)\n"
                "print('unexpected fake python args: ' + repr(args), file=sys.stderr)\n"
                "raise SystemExit(97)\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            view_args_file = root / "view-args.json"
            for tool_name in ["node", "npm", "curl"]:
                tool = tools / tool_name
                tool.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                tool.chmod(0o755)

            result = run_start_local_evaluation(
                ["--", "./run-agent.sh"],
                cwd=app_root,
                env={
                    "AGENT_CWD_FILE": str(cwd_file),
                    "AGENT_CAPSULE_CONSOLE_PORT": "3999",
                    "AGENT_CAPSULE_PYTHON": str(fake_python),
                    "AGENT_CAPSULE_REUSE_CONSOLE": "1",
                    "AGENT_CAPSULE_SKIP_CONSOLE_BUILD": "1",
                    "AGENT_CAPSULE_EVALUATION_TTL_MINUTES": "99999",
                    "FAKE_TRACE_STATE": str(state_file),
                    "FAKE_VIEW_ARGS_FILE": str(view_args_file),
                    "PATH": f"{tools}:{os.environ['PATH']}",
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(cwd_file.read_text(encoding="utf-8").strip(), str(app_root.resolve()))
            self.assertIn(f"Agent command working directory: {app_root.resolve()}", result.stdout)
            self.assertIn("Open this private review link:", result.stdout)
            self.assertIn("http://127.0.0.1:3999/", result.stdout)
            self.assertIn("Expires at: 2026-01-01T02:00:00Z", result.stdout)
            self.assertIn("Requested JWT lifetime: 99999 minutes, capped to 8 hours.", result.stdout)
            view_args = json.loads(view_args_file.read_text(encoding="utf-8"))
            ttl_index = view_args.index("--evaluation-ttl-minutes")
            self.assertEqual(view_args[ttl_index + 1], "99999")

    def test_rejects_nested_example_flag(self) -> None:
        result = run_start_local_review(["--", "python3", "agent.py", "--example"])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Blocked non-customer command marker", result.stderr)
        self.assertIn("--example", result.stderr)

    def test_rejects_bundled_source_checkout_command(self) -> None:
        result = run_start_local_review([
            "--",
            "python3",
            "examples/claims-triage-python/claims_triage.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("examples/claims-triage-python", result.stderr)

    def test_rejects_generic_example_directory(self) -> None:
        result = run_start_local_review(["--", "python3", "examples/other-agent.py"])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)
        self.assertIn("example directory", result.stderr)

    def test_rejects_demo_mock_sample_and_fixture_commands(self) -> None:
        for command in [
            ["--", "python3", "demo_agent.py"],
            ["--", "python3", "mock_agent.py"],
            ["--", "python3", "sample_agent.py"],
            ["--", "python3", "customer-demo-agent.py"],
            ["--", "python3", "customer_mock_agent.py"],
            ["--", "python3", "customer.sample.agent.py"],
            ["--", "python3", "fixtures/agent.py"],
            ["--", "npm", "run", "test"],
            ["--", "npm", "run", "fake-agent"],
            ["--", "python3", "stub_agent.py"],
            ["--", "npm", "run", "dev"],
            ["--", "python3", "dummy_agent.py"],
        ]:
            with self.subTest(command=command):
                result = run_start_local_review(command)

                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("requires a real agent command", result.stderr)

    def test_rejects_placeholder_copy_paste_command(self) -> None:
        result = run_start_local_review(["--", "python3", "path/to/your_agent.py"])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("path/to/", result.stderr)

    def test_prepare_handoff_rejects_source_checkout_example(self) -> None:
        result = run_prepare_handoff([
            "--company",
            "FounderCo",
            "--",
            "python3",
            "examples/claims-triage-python/claims_triage.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)
        self.assertIn("examples/claims-triage-python", result.stderr)

    def test_client_readiness_rejects_non_real_command_before_full_gate(self) -> None:
        result = run_client_readiness(["--", "python3", "demo_agent.py"])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)
        self.assertNotIn("Local review preflight", result.stdout)

    def test_enterprise_pilot_check_requires_manifest_before_full_gate(self) -> None:
        result = run_enterprise_pilot_check(["--", "python3", "billing_agent.py"])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires --manifest", result.stderr)

    def test_enterprise_pilot_check_rejects_demo_command_before_full_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text("{}", encoding="utf-8")
            result = run_enterprise_pilot_check(["--manifest", str(manifest), "--", "python3", "demo_agent.py"])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)

    def test_enterprise_pilot_check_passes_when_report_is_ready(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            trust_record = root / "trust.enterprise-trust-record.json"
            verify = root / "verify.sh"
            report = root / "report.py"
            manifest.write_text("{}", encoding="utf-8")
            trust_record.write_text("{}", encoding="utf-8")
            verify.write_text(
                "#!/usr/bin/env bash\n"
                "echo 'Real-agent readiness check passed.'\n"
                "echo 'Enterprise trust record: %s'\n" % trust_record,
                encoding="utf-8",
            )
            report.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                "out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
                "payload = {'overall_status': 'enterprise_pilot_ready', 'required_actions': []}\n"
                "if '--markdown' in sys.argv:\n"
                "    out.write_text('# Ready\\n', encoding='utf-8')\n"
                "else:\n"
                "    out.write_text(json.dumps(payload), encoding='utf-8')\n"
                "    if '--json' in sys.argv: print(json.dumps({'ok': True, **payload}))\n",
                encoding="utf-8",
            )
            verify.chmod(0o755)
            report.chmod(0o755)

            result = run_enterprise_pilot_check(
                ["--manifest", str(manifest), "--", "python3", "billing_agent.py"],
                env={
                    "AGENT_CAPSULE_VERIFY_REAL_AGENT_REVIEW": str(verify),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT": str(report),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_OUTPUT_ROOT": str(root / "out"),
                },
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Enterprise pilot check passed", result.stdout)

    def test_enterprise_pilot_check_fails_when_report_has_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "manifest.json"
            trust_record = root / "trust.enterprise-trust-record.json"
            verify = root / "verify.sh"
            report = root / "report.py"
            manifest.write_text("{}", encoding="utf-8")
            trust_record.write_text("{}", encoding="utf-8")
            verify.write_text(
                "#!/usr/bin/env bash\n"
                "echo 'Real-agent readiness check passed.'\n"
                "echo 'Enterprise trust record: %s'\n" % trust_record,
                encoding="utf-8",
            )
            report.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                "out = Path(sys.argv[sys.argv.index('--output') + 1])\n"
                "payload = {'overall_status': 'single_run_customer_review_ready_enterprise_gaps', 'required_actions': ['Attach a signed manifest.']}\n"
                "if '--markdown' in sys.argv:\n"
                "    out.write_text('# Gaps\\n', encoding='utf-8')\n"
                "else:\n"
                "    out.write_text(json.dumps(payload), encoding='utf-8')\n"
                "    if '--json' in sys.argv: print(json.dumps({'ok': True, **payload}))\n",
                encoding="utf-8",
            )
            verify.chmod(0o755)
            report.chmod(0o755)

            result = run_enterprise_pilot_check(
                ["--manifest", str(manifest), "--", "python3", "billing_agent.py"],
                env={
                    "AGENT_CAPSULE_VERIFY_REAL_AGENT_REVIEW": str(verify),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_REPORT": str(report),
                    "AGENT_CAPSULE_ENTERPRISE_PILOT_OUTPUT_ROOT": str(root / "out"),
                },
            )

        self.assertEqual(result.returncode, 1)
        self.assertIn("Enterprise pilot check failed", result.stderr)
        self.assertIn("Attach a signed manifest", result.stderr)

    def test_prepare_handoff_dry_run_prints_gate_and_packet_commands(self) -> None:
        result = run_prepare_handoff([
            "--company",
            "FounderCo",
            "--feedback-id",
            "founder-001",
            "--dry-run",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("client-readiness-check.sh", result.stdout)
        self.assertIn("create-founder-handoff-packet.py", result.stdout)
        self.assertIn('bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py', result.stdout)
        self.assertIn("Dry run complete", result.stdout)

    def test_prepare_handoff_attaches_readiness_gate_receipt_with_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_root = root / "customer-app"
            fake_readiness = root / "client-readiness-check.sh"
            fake_create = root / "create-founder-handoff-packet.sh"
            env_file = root / "readiness-env.json"
            create_args = root / "create-args.txt"
            app_root.mkdir()
            fake_readiness.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "python3 - <<'PY'\n"
                "import json, os\n"
                "from pathlib import Path\n"
                "env_path = Path(os.environ['FAKE_READINESS_ENV'])\n"
                "summary = Path(os.environ['AGENT_CAPSULE_VERIFY_SUMMARY'])\n"
                "receipt = Path(os.environ['AGENT_CAPSULE_READINESS_RECEIPT'])\n"
                "preflight = Path(os.environ['AGENT_CAPSULE_PREFLIGHT_RECEIPT'])\n"
                "for path in [summary, receipt, preflight]:\n"
                "    path.parent.mkdir(parents=True, exist_ok=True)\n"
                "summary.write_text(json.dumps({'summary_type': 'agent_capsule.real_agent_readiness_verification', 'status': 'passed'}) + '\\n', encoding='utf-8')\n"
                "preflight.write_text(json.dumps({'receipt_type': 'agent_capsule.local_review_preflight_receipt', 'status': 'passed'}) + '\\n', encoding='utf-8')\n"
                "receipt.write_text(json.dumps({'receipt_type': 'agent_capsule.client_readiness_receipt', 'status': 'passed', 'preflight_receipt': str(preflight), 'preflight': {'receipt_type': 'agent_capsule.local_review_preflight_receipt'}}) + '\\n', encoding='utf-8')\n"
                "env_path.write_text(json.dumps({'summary': str(summary), 'receipt': str(receipt), 'preflight': str(preflight), 'agent_workdir': os.environ.get('AGENT_CAPSULE_AGENT_WORKDIR')}, indent=2, sort_keys=True), encoding='utf-8')\n"
                "PY\n",
                encoding="utf-8",
            )
            fake_readiness.chmod(0o755)
            fake_create.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "printf '%s\\n' \"$@\" > \"$FAKE_CREATE_ARGS\"\n"
                "manifest=\"$FAKE_MANIFEST\"\n"
                "mkdir -p \"$(dirname \"$manifest\")\"\n"
                "printf '{}\\n' > \"$manifest\"\n"
                "echo 'Founder handoff packet created.'\n"
                "echo \"Manifest: $manifest\"\n",
                encoding="utf-8",
            )
            fake_create.chmod(0o755)

            result = run_prepare_handoff(
                [
                    "--company",
                    "FounderCo",
                    "--",
                    "npm",
                    "run",
                    "agent",
                ],
                cwd=app_root,
                env={
                    "AGENT_CAPSULE_CLIENT_READINESS_CHECK": str(fake_readiness),
                    "AGENT_CAPSULE_CREATE_FOUNDER_HANDOFF_PACKET": str(fake_create),
                    "FAKE_CREATE_ARGS": str(create_args),
                    "FAKE_MANIFEST": str(root / "handoff" / "manifest.json"),
                    "FAKE_READINESS_ENV": str(env_file),
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            readiness_env = json.loads(env_file.read_text(encoding="utf-8"))
            self.assertEqual(readiness_env["agent_workdir"], str(app_root.resolve()))
            receipt = Path(readiness_env["receipt"])
            preflight = Path(readiness_env["preflight"])
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["preflight_receipt"], str(preflight))
            self.assertEqual(payload["preflight"]["receipt_type"], "agent_capsule.local_review_preflight_receipt")
            args = create_args.read_text(encoding="utf-8").splitlines()
            self.assertIn("--readiness-receipt", args)
            self.assertEqual(args[args.index("--readiness-receipt") + 1], str(receipt))
            self.assertIn("Client readiness receipt: %s" % receipt, result.stdout)
            self.assertIn("Preflight receipt: %s" % preflight, result.stdout)

    def test_prepare_handoff_skip_readiness_requires_internal_draft(self) -> None:
        result = run_prepare_handoff([
            "--company",
            "FounderCo",
            "--skip-readiness",
            "--dry-run",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--skip-readiness no longer creates a sendable founder packet", result.stderr)

        result = run_prepare_handoff([
            "--company",
            "FounderCo",
            "--skip-readiness",
            "--internal-draft",
            "--dry-run",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--internal-draft", result.stdout)

    def test_clone_to_proof_dry_run_prints_sendable_handoff_flow(self) -> None:
        result = run_clone_to_proof([
            "--company",
            "FounderCo",
            "--dry-run",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Founder clone-to-proof check", result.stdout)
        self.assertIn("agent_capsule.founder_clone_to_proof_receipt", result.stdout)
        self.assertIn("prepare-founder-handoff.sh", result.stdout)
        self.assertIn("python3 billing_agent.py", result.stdout)
        self.assertIn("Dry run complete", result.stdout)

    def test_clone_to_proof_rejects_source_checkout_example(self) -> None:
        result = run_clone_to_proof([
            "--company",
            "FounderCo",
            "--",
            "python3",
            "examples/claims-triage-python/claims_triage.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)
        self.assertIn("examples/claims-triage-python", result.stderr)

    def test_clone_to_proof_writes_receipt_with_stubbed_prepare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_prepare = root / "prepare-founder-handoff.sh"
            receipt = root / "clone-to-proof-receipt.json"
            fake_prepare.write_text(
                "#!/usr/bin/env bash\n"
                "echo 'stub prepare-founder-handoff passed'\n",
                encoding="utf-8",
            )
            fake_prepare.chmod(0o755)

            result = run_clone_to_proof(
                [
                    "--company",
                    "FounderCo",
                    "--receipt-output",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
                env={"AGENT_CAPSULE_PREPARE_FOUNDER_HANDOFF": str(fake_prepare)},
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Clone-to-proof receipt:", result.stdout)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.founder_clone_to_proof_receipt")
            self.assertEqual(payload["status"], "passed")
            self.assertEqual(payload["send_status"], "ready_to_send_after_generated_handoff_packet")
            self.assertEqual(payload["founder_validation_status"], "not_claimed_until_25_qualified_real_agent_reviews")
            self.assertEqual(payload["company"], "FounderCo")
            self.assertEqual(payload["agent_command_argv"], ["python3", "billing_agent.py"])
            self.assertIn("25-30 distinct external", payload["not_a_substitute_for"][0])

    def test_send_founder_review_dry_run_prints_full_send_flow(self) -> None:
        result = run_send_founder_review([
            "--company",
            "FounderCo",
            "--dry-run",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Founder review send packet", result.stdout)
        self.assertIn("agent_capsule.founder_review_send_receipt", result.stdout)
        self.assertIn("prepare-founder-handoff.sh", result.stdout)
        self.assertIn("export-founder-review-packet.py", result.stdout)
        self.assertIn("python3 billing_agent.py", result.stdout)
        self.assertIn("Dry run complete", result.stdout)

    def test_send_customer_pilot_review_alias_help_is_customer_facing(self) -> None:
        result = run_send_customer_pilot_review(["--help"])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("send-customer-pilot-review.sh", result.stdout)
        self.assertIn("sendable customer/founder pilot review packet", result.stdout)
        self.assertIn("agent_capsule.founder_review_send_receipt", result.stdout)
        self.assertNotIn("Usage:\n  bash scripts/send-founder-review.sh", result.stdout)

    def test_send_customer_pilot_review_alias_delegates_to_guarded_send_flow(self) -> None:
        result = run_send_customer_pilot_review([
            "--company",
            "FounderCo",
            "--dry-run",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Customer pilot review send packet", result.stdout)
        self.assertIn("agent_capsule.founder_review_send_receipt", result.stdout)
        self.assertIn("check-real-agent-command.py", SEND_FOUNDER_REVIEW.read_text(encoding="utf-8"))
        self.assertIn("Dry run complete", result.stdout)
        self.assertNotIn("Founder review send packet", result.stdout)

    def test_send_customer_pilot_review_dry_run_shows_external_app_workdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_root = Path(tmp) / "customer-app"
            app_root.mkdir()

            result = run_send_customer_pilot_review(
                [
                    "--company",
                    "FounderCo",
                    "--dry-run",
                    "--",
                    "npm",
                    "run",
                    "agent",
                ],
                cwd=app_root,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"Agent command working directory: {app_root.resolve()}", result.stdout)

    def test_send_founder_review_dry_run_reuses_readiness_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "readiness-receipt.json"
            write_receipt(receipt, ["python3", "billing_agent.py"], git_commit=current_git_commit())

            result = run_send_founder_review([
                "--company",
                "FounderCo",
                "--readiness-receipt",
                str(receipt),
                "--dry-run",
                "--",
                "python3",
                "billing_agent.py",
            ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Receipt-verified handoff packet", result.stdout)
        self.assertIn("create-founder-handoff-packet.py", result.stdout)
        self.assertIn("--readiness-receipt", result.stdout)
        self.assertIn(str(receipt), result.stdout)
        self.assertIn("export-founder-review-packet.py", result.stdout)
        self.assertIn("Dry run complete", result.stdout)

    def test_send_founder_review_rejects_source_checkout_example(self) -> None:
        result = run_send_founder_review([
            "--company",
            "FounderCo",
            "--",
            "python3",
            "examples/claims-triage-python/claims_triage.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)
        self.assertIn("examples/claims-triage-python", result.stderr)

    def test_send_founder_review_writes_receipt_and_safe_zip_with_stubbed_prepare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app_root = root / "customer-app"
            fake_prepare = root / "prepare-founder-handoff.sh"
            packet_root = root / "packet"
            receipt = root / "send-receipt.json"
            exports = root / "exports"
            workdir_file = root / "agent-workdir.txt"
            product_reference = "Git tag v0.1.0 at commit abc123"
            app_root.mkdir()
            fake_prepare.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "printf '%s\\n' \"${AGENT_CAPSULE_AGENT_WORKDIR:-missing}\" > \"$FAKE_AGENT_WORKDIR_FILE\"\n"
                "root=\"$FAKE_SEND_ROOT/packet\"\n"
                "mkdir -p \"$root\"\n"
                "cat > \"$root/handoff.md\" <<'EOF'\n"
                "Run This Review\n"
                "Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123\n"
                "Run your real agent and click Complete evidence package.\n"
                "bash \"$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh\" -- python3 billing_agent.py\n"
                "bash \"$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh\" -- python3 billing_agent.py\n"
                "Do not send review access JWTs, bearer tokens, private review links, raw payloads, or encrypted sidecars.\n"
                "TRACE claim JWT and gateway claim JWT are verifier artifacts and are share-safe only with their `.sha256` sidecars.\n"
                "Package the completed feedback with --customer-return-zip \"$CUSTOMER_RETURN_ZIP\" and send back the scoreable review return zip.\n"
                "EOF\n"
                "printf 'Reviewed Agent Capsule product: Git tag v0.1.0 at commit abc123\\nConfirm real agent evidence and feedback before counting the review.\\n' > \"$root/ENTERPRISE_REVIEW_CHECKLIST.md\"\n"
                "printf 'safe feedback\\n' > \"$root/feedback.md\"\n"
                "python3 - \"$root\" <<'PY'\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                "root = Path(sys.argv[1])\n"
                "payload = {\n"
                "    'manifest_type': 'agent_capsule.founder_handoff_packet',\n"
                "    'manifest_version': 1,\n"
                "    'company': 'FounderCo',\n"
                "    'reviewed_product_reference': 'Git tag v0.1.0 at commit abc123',\n"
                "    'send_status': 'ready_to_send',\n"
                "    'readiness_receipt': str(root / 'readiness-receipt.json'),\n"
                "    'readiness_receipt_status': 'passed',\n"
                "    'verified_review_session_id': 'session-test-001',\n"
                "    'verified_artifacts': {'evidence_package': {'relative_path': '.agent-capsule/review-sessions/session-test-001/evidence/pkg.json', 'sha256': 'sha256:' + 'a' * 64}},\n"
                "    'packet': str(root / 'handoff.md'),\n"
                "    'enterprise_checklist': str(root / 'ENTERPRISE_REVIEW_CHECKLIST.md'),\n"
                "    'feedback_form': str(root / 'feedback.md'),\n"
                "}\n"
                "(root / 'manifest.json').write_text(json.dumps(payload, indent=2, sort_keys=True) + '\\n', encoding='utf-8')\n"
                "PY\n"
                "echo 'Founder handoff packet created.'\n"
                "echo \"Manifest: $root/manifest.json\"\n",
                encoding="utf-8",
            )
            fake_prepare.chmod(0o755)

            result = run_send_founder_review(
                [
                    "--company",
                    "FounderCo",
                    "--product-reference",
                    product_reference,
                    "--export-output-dir",
                    str(exports),
                    "--receipt-output",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
                cwd=app_root,
                env={
                    "AGENT_CAPSULE_PREPARE_FOUNDER_HANDOFF": str(fake_prepare),
                    "FAKE_AGENT_WORKDIR_FILE": str(workdir_file),
                    "FAKE_SEND_ROOT": str(root),
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(workdir_file.read_text(encoding="utf-8").strip(), str(app_root.resolve()))
            self.assertIn(f"Agent command working directory: {app_root.resolve()}", result.stdout)
            self.assertIn("Sendable founder review zip:", result.stdout)
            self.assertIn("Send-readiness report:", result.stdout)
            self.assertTrue((packet_root / "manifest.json").exists())
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            send_readiness = json.loads((root / "send-receipt.send-readiness.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.founder_review_send_receipt")
            self.assertEqual(send_readiness["receipt_type"], "agent_capsule.founder_review_send_readiness")
            self.assertEqual(send_readiness["send_kind"], "single_founder_review")
            self.assertEqual(send_readiness["status"], "ready_to_send")
            self.assertTrue((root / "send-receipt.send-readiness.md").exists())
            self.assertEqual(payload["status"], "ready_to_send")
            self.assertEqual(payload["send_status"], "ready_to_send_zip_export_created")
            self.assertEqual(payload["founder_validation_status"], "not_claimed_until_25_qualified_real_agent_reviews")
            self.assertEqual(payload["agent_command_argv"], ["python3", "billing_agent.py"])
            self.assertEqual(payload["export"]["export_type"], "agent_capsule.founder_review_packet_export")
            self.assertEqual(payload["export_verification"]["receipt_type"], "agent_capsule.founder_review_packet_verification")
            self.assertTrue(payload["export_verification"]["ok"])
            self.assertTrue(Path(payload["sendable_zip"]).exists())
            self.assertIn("review access JWTs or bearer tokens", payload["do_not_send"])
            self.assertIn("private review links", payload["do_not_send"])
            self.assertIn("local service logs", payload["do_not_send"])
            self.assertIn("return_contract", payload)
            self.assertEqual(payload["return_contract"][0]["review_type"], "evidence_only")
            self.assertIn("generated .customer-return.zip", payload["return_contract"][0]["expected_files"])
            self.assertEqual(payload["return_contract"][1]["review_type"], "scored_founder_customer_feedback")
            self.assertNotIn("signed localhost URLs", payload["do_not_send"])
            self.assertNotIn("bridge logs", payload["do_not_send"])

    def test_send_founder_review_reuses_receipt_and_writes_safe_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receipt = root / "readiness-receipt.json"
            send_receipt = root / "send-receipt.json"
            exports = root / "exports"
            handoffs = root / "handoffs"
            absolute_review_session = str(ROOT / ".agent-capsule/review-sessions/session-test-001")
            absolute_summary = str(ROOT / ".agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json")
            product_reference = "Git tag v0.1.0 at commit abc123"
            write_receipt(
                receipt,
                ["python3", "billing_agent.py"],
                git_commit=current_git_commit(),
                review_session=absolute_review_session,
                summary_path=absolute_summary,
            )

            result = run_send_founder_review(
                [
                    "--company",
                    "FounderCo",
                    "--product-reference",
                    product_reference,
                    "--readiness-receipt",
                    str(receipt),
                    "--export-output-dir",
                    str(exports),
                    "--receipt-output",
                    str(send_receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
                env={
                    "AGENT_CAPSULE_FOUNDER_HANDOFF_OUTPUT_ROOT": str(handoffs),
                },
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Receipt-verified handoff packet", result.stdout)
            self.assertIn("Sendable founder review zip:", result.stdout)
            self.assertIn("Send-readiness report:", result.stdout)
            self.assertIn("Founder send message:", result.stdout)
            self.assertIn("Reviewed product: " + product_reference, result.stdout)
            payload = json.loads(send_receipt.read_text(encoding="utf-8"))
            send_readiness = json.loads((root / "send-receipt.send-readiness.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.founder_review_send_receipt")
            self.assertEqual(send_readiness["receipt_type"], "agent_capsule.founder_review_send_readiness")
            self.assertEqual(send_readiness["send_kind"], "single_founder_review")
            self.assertEqual(send_readiness["status"], "ready_to_send")
            self.assertIn("Copyable Send Messages", (root / "send-receipt.send-readiness.md").read_text(encoding="utf-8"))
            self.assertEqual(payload["readiness_receipt"], str(receipt))
            self.assertEqual(payload["reviewed_product_reference"], product_reference)
            self.assertIn("create-founder-handoff-packet.py", payload["handoff_command"])
            self.assertIn("--product-reference", payload["handoff_command"])
            self.assertIn(product_reference, shlex.split(payload["handoff_command"]))
            self.assertEqual(payload["agent_command_argv"], ["python3", "billing_agent.py"])
            self.assertEqual(payload["export"]["export_type"], "agent_capsule.founder_review_packet_export")
            self.assertTrue(Path(payload["sendable_zip"]).exists())
            self.assertIn("Send only", payload["founder_send_message"])
            self.assertIn("reviewed Agent Capsule product reference", payload["founder_send_message"])
            self.assertIn(product_reference, payload["founder_send_message"])
            self.assertIn("START_HERE.md first", payload["founder_send_message"])
            self.assertIn(".customer-return.zip plus its .sha256 sidecar", payload["founder_send_message"])
            self.assertIn("generated review return zip plus its .sha256 sidecar", payload["founder_send_message"])
            self.assertIn("include reviewed_product_reference beside the packet zip in the secure send channel", payload["operator_next_steps"])
            self.assertIn("tell the reviewer to open packet-local START_HERE.md first", payload["operator_next_steps"])
            self.assertIn("collect only the files listed for that review type in return_contract", payload["operator_next_steps"])
            self.assertEqual(payload["expected_reviewer_return"], [
                "evidence-only: generated .customer-return.zip",
                "evidence-only: generated .customer-return.zip .sha256 sidecar",
                "scored feedback: generated review return zip",
                "scored feedback: generated review return zip .sha256 sidecar",
            ])
            self.assertEqual(payload["return_contract"][0]["review_type"], "evidence_only")
            self.assertIn("generated .customer-return.zip", payload["return_contract"][0]["expected_files"])
            self.assertEqual(payload["return_contract"][1]["review_type"], "scored_founder_customer_feedback")
            with zipfile.ZipFile(payload["sendable_zip"]) as archive:
                names = set(archive.namelist())
                self.assertTrue(any(name.endswith("/START_HERE.md") for name in names))
                self.assertTrue(any(name.endswith("/LIMITATIONS.md") for name in names))
                self.assertTrue(any(name.endswith("/CUSTOMER_PILOT_HANDOFF.md") for name in names))
                self.assertTrue(any(name.endswith("/EXPORT_MANIFEST.json") for name in names))
                export_manifest_name = next(name for name in names if name.endswith("/EXPORT_MANIFEST.json"))
                export_manifest = archive.read(export_manifest_name).decode("utf-8")
                self.assertIn("CUSTOMER_PILOT_HANDOFF.md", export_manifest)
                self.assertIn(product_reference, export_manifest)
                self.assertNotIn(str(root), export_manifest)
                combined = "\n".join(
                    name + "\n" + archive.read(name).decode("utf-8", "ignore")
                    for name in archive.namelist()
                )
                self.assertNotIn(str(ROOT), combined)
                self.assertIn(".agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json", combined)
                handoff_name = next(name for name in names if name.endswith("/handoff.md"))
                checklist_name = next(name for name in names if name.endswith("/ENTERPRISE_REVIEW_CHECKLIST.md"))
                start_here_name = next(name for name in names if name.endswith("/START_HERE.md"))
                limitations_name = next(name for name in names if name.endswith("/LIMITATIONS.md"))
                customer_handoff_name = next(name for name in names if name.endswith("/CUSTOMER_PILOT_HANDOFF.md"))
                handoff_text = archive.read(handoff_name).decode("utf-8")
                checklist_text = archive.read(checklist_name).decode("utf-8")
                start_here_text = archive.read(start_here_name).decode("utf-8")
                limitations_text = archive.read(limitations_name).decode("utf-8")
                customer_handoff_text = archive.read(customer_handoff_name).decode("utf-8")
                self.assertIn(product_reference, start_here_text)
                self.assertIn("Reviewed Agent Capsule product: " + product_reference, handoff_text)
                self.assertIn("Reviewed Agent Capsule product: " + product_reference, checklist_text)
                self.assertIn("No Agent Capsule account or hosted login is expected", start_here_text)
                self.assertIn("Three-Step Review", start_here_text)
                self.assertIn("For evidence-only review, send back only the generated `.customer-return.zip` plus its `.sha256` sidecar", start_here_text)
                self.assertIn("package the generated customer return zip plus feedback into a scoreable review return zip", start_here_text)
                self.assertNotIn("click **Create customer return zip**", start_here_text)
                self.assertIn("Open These Files In Order", start_here_text)
                self.assertIn("Required Checkout", start_here_text)
                self.assertIn("reviewed Agent Capsule product reference", start_here_text)
                self.assertIn("Success Criteria", start_here_text)
                self.assertIn("not a landing page, login page, canned workspace, or bundled source-checkout example", start_here_text)
                self.assertIn("all six share-safe artifacts", start_here_text)
                self.assertIn("Complete evidence package", start_here_text)
                self.assertIn("feedback-form.md", start_here_text)
                self.assertIn('AGENT_CAPSULE_CHECKOUT="$(pwd)"', start_here_text)
                self.assertIn("run the customer pilot doctor and launch commands in `handoff.md`", start_here_text)
                self.assertIn("LIMITATIONS.md", start_here_text)
                self.assertIn("packet-local `LIMITATIONS.md`", start_here_text)
                self.assertIn("before making founder-readiness, enterprise-readiness, AgentTrust, TRACE, cMCP, hardware-attestation, or hosted-production claims", start_here_text)
                self.assertIn("Explicit Non-Claims", limitations_text)
                self.assertIn("Founder-Readiness Claim", limitations_text)
                self.assertIn("Third-party AgentTrust acceptance", limitations_text)
                self.assertIn("Customer Pilot Handoff", customer_handoff_text)
                self.assertIn("not a hosted login flow and not a canned workspace", customer_handoff_text)
                self.assertIn("package-customer-review-return.py", customer_handoff_text)
                self.assertIn("verify-enterprise-buyer-packet.py", customer_handoff_text)
                self.assertIn("No Agent Capsule account or hosted login is expected", handoff_text)
                self.assertIn("Run This Review", handoff_text)
                self.assertIn('export AGENT_CAPSULE_CHECKOUT="$(pwd)"', handoff_text)
                self.assertIn('cd "$COMPANY_AGENT_CHECKOUT"', handoff_text)
                self.assertIn('bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- python3 billing_agent.py', handoff_text)
                self.assertIn('bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py', handoff_text)
                self.assertIn("Packet Readiness Receipt", handoff_text)
                self.assertIn("not a substitute for the evaluator's own generated evidence package", handoff_text)
                self.assertNotIn("Operator Pre-Send Readiness", handoff_text)
                self.assertNotIn("From the repository root, run:", handoff_text)
                self.assertIn("Five-Minute Success Criteria", handoff_text)
                self.assertIn("Open the private review link printed by `start-local-review.sh`", handoff_text)
                self.assertIn("all six share-safe artifacts", checklist_text)
                self.assertIn("customer return zip for eligible real-agent reviews", handoff_text)
                self.assertNotIn("click **Create customer return zip**", handoff_text)
                self.assertIn("Customer Return Artifacts", handoff_text)
                self.assertIn("The link is short-lived, secret local access", handoff_text)
                self.assertIn("Return modes", handoff_text)
                self.assertIn("Evidence-only return: send the console `.customer-return.zip` plus its `.sha256` sidecar", handoff_text)
                self.assertIn("Scored founder/customer feedback: complete `feedback-form.md`", handoff_text)
                self.assertIn("Preferred scored return: use the console-generated `.customer-return.zip` as the evidence input", handoff_text)
                self.assertIn('export ARTIFACT_ROOT="$COMPANY_AGENT_CHECKOUT"', handoff_text)
                self.assertIn('--artifact-root "$ARTIFACT_ROOT"', handoff_text)
                self.assertNotIn('--artifact-root "$AGENT_CAPSULE_CHECKOUT"', handoff_text)
                self.assertIn('export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"', handoff_text)
                self.assertIn('--customer-return-zip "$CUSTOMER_RETURN_ZIP"', handoff_text)
                self.assertIn("created the customer return zip for eligible real-agent reviews", checklist_text)
                self.assertIn("The final scored review return zip contains the completed feedback form plus same-session evidence", checklist_text)
                self.assertNotIn("The returned `.customer-return.zip` file", checklist_text)
                self.assertIn("Return modes", checklist_text)
                self.assertIn("Evidence-only return: send the console `.customer-return.zip` plus its `.sha256` sidecar", checklist_text)
                self.assertIn("Scored founder/customer feedback: complete `feedback-form.md`", checklist_text)
                self.assertIn("package the generated customer return zip plus feedback into a scoreable review return zip", checklist_text)
                self.assertIn('export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"', checklist_text)
                self.assertIn('--customer-return-zip "$CUSTOMER_RETURN_ZIP"', checklist_text)
                self.assertIn("Review Counts Only If", checklist_text)
                self.assertIn("Packet Readiness Receipt", checklist_text)
                self.assertNotIn("Operator Pre-Send Readiness", checklist_text)
                self.assertIn("<enterprise-trust-record-json-from-your-review>", checklist_text)
                self.assertNotIn("python3 scripts/trust-record-conformance.py \\\n  .agent-capsule", checklist_text)
                self.assertIn("Click **Complete evidence package**", handoff_text)
                self.assertIn('--feedback-form "$PACKET_DIR/feedback-form.md"', handoff_text)
                self.assertIn('--feedback-form "$PACKET_DIR/feedback-form.md"', checklist_text)
                manifest_name = next(name for name in names if name.endswith("/manifest.json"))
                manifest_payload = json.loads(archive.read(manifest_name).decode("utf-8"))
                self.assertEqual(
                    manifest_payload["verified_artifacts_scope"],
                    "operator_pre_send_readiness_only_not_evaluator_return_artifacts",
                )
                self.assertTrue(manifest_payload["evaluator_must_generate_own_artifacts"])
                self.assertNotIn("--feedback-form .agent-capsule/founder-feedback", handoff_text)
                self.assertNotIn("--feedback-form .agent-capsule/founder-feedback", checklist_text)

    def test_send_founder_review_batch_dry_run_prints_full_batch_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reviewers = Path(tmp) / "reviewers.csv"
            write_reviewers_csv(reviewers, count=25)

            result = run_send_founder_review_batch([
                "--batch",
                "yc-batch",
                "--reviewers-file",
                str(reviewers),
                "--dry-run",
                "--",
                "python3",
                "billing_agent.py",
            ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Founder review batch send", result.stdout)
        self.assertIn("agent_capsule.founder_review_batch_send_receipt", result.stdout)
        self.assertIn("Reviewer cohort preflight", result.stdout)
        self.assertIn("--validate-cohort-only", result.stdout)
        self.assertIn("client-readiness-check.sh", result.stdout)
        self.assertIn("create-founder-review-batch.py", result.stdout)
        self.assertIn("export-founder-review-packet.py", result.stdout)
        self.assertIn("Dry run complete", result.stdout)

    def test_send_customer_pilot_batch_alias_help_is_customer_facing(self) -> None:
        result = run_send_customer_pilot_batch(["--help"])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("send-customer-pilot-batch.sh", result.stdout)
        self.assertIn("25-30 reviewer-scoped customer/founder pilot packets", result.stdout)
        self.assertIn("agent_capsule.founder_review_batch_send_receipt", result.stdout)
        self.assertNotIn("Usage:\n  bash scripts/send-founder-review-batch.sh", result.stdout)

    def test_send_customer_pilot_batch_alias_delegates_to_guarded_batch_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reviewers = Path(tmp) / "reviewers.csv"
            write_reviewers_csv(reviewers, count=25)

            result = run_send_customer_pilot_batch([
                "--batch",
                "yc-batch",
                "--reviewers-file",
                str(reviewers),
                "--dry-run",
                "--",
                "python3",
                "billing_agent.py",
            ])

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Customer pilot review batch send", result.stdout)
        self.assertIn("agent_capsule.founder_review_batch_send_receipt", result.stdout)
        self.assertIn("Reviewer cohort preflight", result.stdout)
        self.assertIn("Dry run complete", result.stdout)
        self.assertNotIn("Founder review batch send", result.stdout)

    def test_send_founder_review_batch_requires_real_reviewers(self) -> None:
        result = run_send_founder_review_batch([
            "--batch",
            "yc-batch",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires --reviewers-file", result.stderr)

    def test_send_founder_review_batch_rejects_company_only_input(self) -> None:
        result = run_send_founder_review_batch([
            "--batch",
            "yc-batch",
            "--company",
            "Acme",
            "--",
            "python3",
            "billing_agent.py",
        ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Company-only batch input cannot produce a sendable founder review cohort", result.stderr)
        self.assertIn("slot,company,evaluator_name,role,evaluator_type", result.stderr)

    def test_send_founder_review_batch_rejects_source_checkout_example(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reviewers = Path(tmp) / "reviewers.csv"
            write_reviewers_csv(reviewers, count=25)
            result = run_send_founder_review_batch([
                "--batch",
                "yc-batch",
                "--reviewers-file",
                str(reviewers),
                "--",
                "python3",
                "examples/claims-triage-python/claims_triage.py",
            ])

        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("requires a real agent command", result.stderr)
        self.assertIn("examples/claims-triage-python", result.stderr)

    def test_send_founder_review_batch_rejects_weak_cohort_before_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reviewers = root / "reviewers.csv"
            fake_readiness = root / "client-readiness-check.sh"
            readiness_marker = root / "readiness-ran"
            write_weak_reviewers_csv(reviewers, count=25)
            fake_readiness.write_text(
                "#!/usr/bin/env bash\nset -euo pipefail\ntouch %s\n" % readiness_marker,
                encoding="utf-8",
            )
            fake_readiness.chmod(0o755)

            result = run_send_founder_review_batch(
                [
                    "--batch",
                    "yc-batch",
                    "--reviewers-file",
                    str(reviewers),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
                env={"AGENT_CAPSULE_CLIENT_READINESS_CHECK": str(fake_readiness)},
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("sendable founder review batches require a named, balanced external cohort", result.stderr)
            self.assertFalse(readiness_marker.exists())

    def test_send_founder_review_batch_writes_receipt_and_reviewer_scoped_zips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reviewers = root / "reviewers.csv"
            fake_readiness = root / "client-readiness-check.sh"
            batch_root = root / "batches"
            handoff_root = root / "handoffs"
            feedback_root = root / "feedback"
            exports = root / "exports"
            receipt = root / "batch-send-receipt.json"
            write_reviewers_csv(reviewers, count=25)
            write_fake_client_readiness(fake_readiness)

            result = run_send_founder_review_batch(
                [
                    "--batch",
                    "yc-batch",
                    "--reviewers-file",
                    str(reviewers),
                    "--batch-root",
                    str(batch_root),
                    "--handoff-root",
                    str(handoff_root),
                    "--feedback-root",
                    str(feedback_root),
                    "--export-output-dir",
                    str(exports),
                    "--receipt-output",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
                env={"AGENT_CAPSULE_CLIENT_READINESS_CHECK": str(fake_readiness)},
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(payload["receipt_type"], "agent_capsule.founder_review_batch_send_receipt")
            self.assertEqual(payload["status"], "ready_to_send")
            self.assertEqual(payload["send_status"], "ready_to_send_reviewer_zip_exports_created")
            self.assertEqual(payload["reviewer_count"], 25)
            self.assertEqual(payload["cohort_quality"]["status"], "passed")
            self.assertEqual(payload["cohort_quality"]["metrics"]["founder_operator_reviewers"], 10)
            self.assertEqual(payload["cohort_quality"]["metrics"]["technical_builder_reviewers"], 10)
            self.assertEqual(payload["cohort_quality"]["metrics"]["buyer_security_reviewers"], 5)
            self.assertEqual(len(payload["reviewer_zips"]), 25)
            self.assertEqual(len(payload["reviewer_send_plan"]), 25)
            self.assertEqual(payload["reviewer_send_plan"][0]["slot"], "founder-001")
            self.assertEqual(payload["reviewer_send_plan"][0]["company"], "Company 001")
            self.assertEqual(payload["reviewer_send_plan"][0]["evaluator_name"], "Founder 001")
            self.assertEqual(payload["reviewer_send_plan"][0]["zip_path"], payload["reviewer_zips"][0]["zip_path"])
            self.assertIn("START_HERE.md first", payload["reviewer_send_plan"][0]["send_message"])
            self.assertIn("Evidence-only return: generated .customer-return.zip plus .sha256 sidecar", payload["reviewer_send_plan"][0]["send_message"])
            self.assertIn("Scored feedback return: generated review return zip plus .sha256 sidecar", payload["reviewer_send_plan"][0]["send_message"])
            self.assertEqual(
                payload["expected_reviewer_return"],
                [
                    "evidence-only: generated .customer-return.zip",
                    "evidence-only: generated .customer-return.zip .sha256 sidecar",
                    "scored feedback: generated review return zip",
                    "scored feedback: generated review return zip .sha256 sidecar",
                ],
            )
            self.assertEqual(payload["return_contract"][0]["review_type"], "evidence_only")
            self.assertIn("generated .customer-return.zip", payload["return_contract"][0]["expected_files"])
            self.assertEqual(payload["return_contract"][1]["review_type"], "scored_founder_customer_feedback")
            self.assertIn("send exactly one reviewer_send_plan zip", payload["operator_next_steps"][0])
            self.assertIn("collect only the files listed for that review type in return_contract", payload["operator_next_steps"])
            self.assertIn("full batch manifest to individual reviewers", payload["do_not_send"])
            self.assertIn("private review links", payload["do_not_send"])
            self.assertIn("local service logs", payload["do_not_send"])
            self.assertNotIn("signed localhost URLs", payload["do_not_send"])
            self.assertNotIn("bridge logs", payload["do_not_send"])
            self.assertEqual(payload["strict_claim_gate"], "bash scripts/score-founder-review-batch.sh --batch yc-batch")
            batch_manifest = json.loads((batch_root / "yc-batch" / "manifest.json").read_text(encoding="utf-8"))
            readiness_receipt = Path(batch_manifest["readiness_receipt"])
            readiness_payload = json.loads(readiness_receipt.read_text(encoding="utf-8"))
            self.assertEqual(readiness_payload["preflight"]["receipt_type"], "agent_capsule.local_review_preflight_receipt")
            self.assertTrue(Path(readiness_payload["preflight_receipt"]).exists())
            self.assertIn("Client readiness receipt: %s" % readiness_receipt, result.stdout)
            self.assertIn("Preflight receipt: %s" % readiness_payload["preflight_receipt"], result.stdout)
            self.assertIn("Reviewer send plan:", result.stdout)
            first_zip = Path(payload["reviewer_zips"][0]["zip_path"])
            self.assertTrue(first_zip.exists())
            with zipfile.ZipFile(first_zip) as archive:
                names = set(archive.namelist())
                self.assertFalse(any(name.endswith("/batch-manifest.json") for name in names))
                self.assertTrue(any(name.endswith("/reviewer-manifest.json") for name in names))
                self.assertTrue(any(name.endswith("/CUSTOMER_PILOT_HANDOFF.md") for name in names))
                reviewer_manifest_name = next(name for name in names if name.endswith("/reviewer-manifest.json"))
                reviewer_manifest = archive.read(reviewer_manifest_name).decode("utf-8")
                self.assertIn('"full_batch_manifest_included": false', reviewer_manifest)
                self.assertIn("CUSTOMER_PILOT_HANDOFF.md", reviewer_manifest)
                customer_handoff_name = next(name for name in names if name.endswith("/CUSTOMER_PILOT_HANDOFF.md"))
                customer_handoff_text = archive.read(customer_handoff_name).decode("utf-8")
                self.assertIn("Customer Pilot Handoff", customer_handoff_text)
                self.assertIn("Founder Send Card", customer_handoff_text)
                self.assertIn("Unzip the attached packet and open START_HERE.md first.", customer_handoff_text)
                self.assertIn("package-customer-review-return.py", customer_handoff_text)
                self.assertNotIn("Company 002", reviewer_manifest)

    def test_create_handoff_accepts_valid_matching_readiness_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "readiness-receipt.json"
            write_receipt(receipt, ["python3", "billing_agent.py"])

            result = run_create_handoff(
                tmp,
                [
                    "--company",
                    "FounderCo",
                    "--output-root",
                    "handoffs",
                    "--product-reference",
                    "private repo https://git.example.com/agent-capsule.git at commit abc123",
                    "--readiness-receipt",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Founder handoff packet created", result.stdout)
            self.assertIn("Start here:", result.stdout)
            self.assertIn("Enterprise checklist:", result.stdout)
            self.assertIn("Manifest:", result.stdout)
            start_here_paths = list(Path(tmp, "handoffs").glob("*/START_HERE.md"))
            self.assertEqual(len(start_here_paths), 1)
            start_here_text = start_here_paths[0].read_text(encoding="utf-8")
            self.assertIn("Open These Files In Order", start_here_text)
            self.assertIn("Reviewed Agent Capsule product: private repo https://git.example.com/agent-capsule.git at commit abc123", start_here_text)
            self.assertIn("Three-Step Review", start_here_text)
            self.assertIn("<REAL_AGENT_APP_CHECKOUT>", start_here_text)
            self.assertIn("Data flow", start_here_text)
            self.assertIn("Complete evidence package", start_here_text)
            checklist_paths = list(Path(tmp, "handoffs").glob("*/ENTERPRISE_REVIEW_CHECKLIST.md"))
            self.assertEqual(len(checklist_paths), 1)
            checklist_text = checklist_paths[0].read_text(encoding="utf-8")
            self.assertIn("Receipt status: passed", checklist_text)
            self.assertIn("Reviewed Agent Capsule product: private repo https://git.example.com/agent-capsule.git at commit abc123", checklist_text)
            self.assertIn('bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- python3 billing_agent.py', checklist_text)
            self.assertIn('bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py', checklist_text)
            self.assertIn('export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"', checklist_text)
            self.assertIn('export CUSTOMER_RETURN_ZIP="<paste exact path from Customer handoff panel>"', checklist_text)
            self.assertIn("software-local Agent Capsule evidence", checklist_text)
            self.assertIn("agent_capsule.external_assurance_evidence.v1", checklist_text)
            self.assertIn("--ed25519-public-key review-public-key.json", checklist_text)
            self.assertNotIn("--signing-secret", checklist_text)
            handoff_paths = list(Path(tmp, "handoffs").glob("*/handoff.md"))
            self.assertEqual(len(handoff_paths), 1)
            handoff_text = handoff_paths[0].read_text(encoding="utf-8")
            self.assertIn("AGENT_CAPSULE_EVALUATION_COMPANY=FounderCo", handoff_text)
            self.assertIn("Reviewed Agent Capsule product: private repo https://git.example.com/agent-capsule.git at commit abc123", handoff_text)
            self.assertIn("Run This Review", handoff_text)
            self.assertIn('export AGENT_CAPSULE_CHECKOUT="$(pwd)"', handoff_text)
            self.assertIn('export COMPANY_AGENT_CHECKOUT="<REAL_AGENT_APP_CHECKOUT>"', handoff_text)
            self.assertIn('cd "$COMPANY_AGENT_CHECKOUT"', handoff_text)
            self.assertIn('bash "$AGENT_CAPSULE_CHECKOUT/scripts/customer-pilot-doctor.sh" -- python3 billing_agent.py', handoff_text)
            self.assertIn('bash "$AGENT_CAPSULE_CHECKOUT/scripts/start-local-review.sh" -- python3 billing_agent.py', handoff_text)
            self.assertIn("customer return zip for eligible real-agent reviews", handoff_text)
            self.assertNotIn("click **Create customer return zip**", handoff_text)
            self.assertNotIn("Open `Review connected run`", handoff_text)
            self.assertIn("Open **Data flow**", handoff_text)
            self.assertIn("click **Confirm selected policy**", handoff_text)
            self.assertIn("Preferred scored return: use the console-generated `.customer-return.zip` as the evidence input", handoff_text)
            self.assertIn('export PACKET_DIR="$HOME/Downloads/agent-capsule-review-packet"', handoff_text)
            self.assertIn('export CUSTOMER_RETURN_ZIP="<paste exact path from Customer handoff panel>"', handoff_text)
            self.assertIn('--customer-return-zip "$CUSTOMER_RETURN_ZIP"', handoff_text)
            self.assertIn('python3 "$AGENT_CAPSULE_CHECKOUT/scripts/package-customer-review-return.py"', handoff_text)
            self.assertIn("trust-record-conformance.py", handoff_text)
            self.assertIn(".agent-capsule/review-sessions/session-test-001/", handoff_text)
            self.assertIn(".agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json", handoff_text)
            self.assertIn("Packet Readiness Receipt", handoff_text)
            self.assertNotIn("Operator Pre-Send Readiness", handoff_text)
            self.assertIn("<enterprise-trust-record-json-from-your-review>", handoff_text)
            self.assertIn("--ed25519-public-key review-public-key.json", handoff_text)
            self.assertNotIn(
                "python3 scripts/trust-record-conformance.py \\\n  .agent-capsule/review-sessions/session-test-001/trust-records/evidence_run_invoice_agent_001.enterprise-trust-record.json",
                handoff_text,
            )
            self.assertNotIn("--signing-secret", handoff_text)
            self.assertNotIn("--claim-receipt-output", handoff_text)
            self.assertNotIn("client-readiness-check.sh", handoff_text)
            self.assertNotIn("From the repository root, run:", handoff_text)
            self.assertNotIn("<agent-name>", handoff_text)
            self.assertNotIn("<agent-version>", handoff_text)
            self.assertNotIn("<summary>", handoff_text)
            feedback_paths = list(Path(tmp, ".agent-capsule", "founder-feedback").glob("*/*.md"))
            self.assertEqual(len(feedback_paths), 1)
            feedback_text = feedback_paths[0].read_text(encoding="utf-8")
            self.assertIn("Real-agent verification summary path: .agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json", feedback_text)
            manifest_paths = list(Path(tmp, "handoffs").glob("*/manifest.json"))
            self.assertEqual(len(manifest_paths), 1)
            manifest = json.loads(manifest_paths[0].read_text(encoding="utf-8"))
            self.assertEqual(manifest["manifest_type"], "agent_capsule.founder_handoff_packet")
            self.assertEqual(manifest["send_status"], "ready_to_send")
            self.assertEqual(manifest["readiness_receipt"], str(receipt))
            self.assertEqual(manifest["readiness_receipt_status"], "passed")
            self.assertEqual(
                manifest["verified_artifacts_scope"],
                "operator_pre_send_readiness_only_not_evaluator_return_artifacts",
            )
            self.assertTrue(manifest["evaluator_must_generate_own_artifacts"])
            self.assertEqual(manifest["readiness_receipt_git_commit"], "abc123")
            self.assertEqual(
                manifest["reviewed_product_reference"],
                "private repo https://git.example.com/agent-capsule.git at commit abc123",
            )
            self.assertEqual(manifest["verified_review_session_id"], "session-test-001")
            self.assertIn("evidence_package", manifest["verified_artifacts"])
            self.assertTrue(manifest["start_here"].endswith("START_HERE.md"))
            self.assertTrue(manifest["enterprise_checklist"].endswith("ENTERPRISE_REVIEW_CHECKLIST.md"))

    def test_create_handoff_rejects_without_receipt_unless_internal_draft(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_create_handoff(
                tmp,
                [
                    "--company",
                    "FounderCo",
                    "--output-root",
                    "handoffs",
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("require --readiness-receipt", result.stderr)

            result = run_create_handoff(
                tmp,
                [
                    "--company",
                    "FounderCo",
                    "--output-root",
                    "handoffs",
                    "--internal-draft",
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            manifest_paths = list(Path(tmp, "handoffs").glob("*/manifest.json"))
            self.assertEqual(len(manifest_paths), 1)
            manifest = json.loads(manifest_paths[0].read_text(encoding="utf-8"))
            self.assertEqual(manifest["send_status"], "draft_missing_readiness_receipt")
            self.assertIsNone(manifest["readiness_receipt"])
            self.assertIsNone(manifest["readiness_receipt_status"])
            self.assertIsNone(manifest["readiness_receipt_git_commit"])
            self.assertTrue(manifest["start_here"].endswith("START_HERE.md"))
            self.assertTrue(Path(tmp, manifest["start_here"]).exists())
            checklist_paths = list(Path(tmp, "handoffs").glob("*/ENTERPRISE_REVIEW_CHECKLIST.md"))
            self.assertEqual(len(checklist_paths), 1)
            checklist_text = checklist_paths[0].read_text(encoding="utf-8")
            self.assertIn("Receipt status: draft_missing_readiness_receipt", checklist_text)

    def test_create_handoff_rejects_mismatched_readiness_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "readiness-receipt.json"
            write_receipt(receipt, ["python3", "different_agent.py"])

            result = run_create_handoff(
                tmp,
                [
                    "--company",
                    "FounderCo",
                    "--output-root",
                    "handoffs",
                    "--readiness-receipt",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("different agent command", result.stderr)

    def test_create_handoff_rejects_receipt_without_real_agent_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "readiness-receipt.json"
            write_receipt(receipt, ["python3", "billing_agent.py"])
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            payload.pop("real_agent_verification")
            payload.pop("real_agent_verification_summary")
            receipt.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            result = run_create_handoff(
                tmp,
                [
                    "--company",
                    "FounderCo",
                    "--output-root",
                    "handoffs",
                    "--readiness-receipt",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must include real_agent_verification", result.stderr)

    def test_create_handoff_rejects_mixed_session_real_agent_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "readiness-receipt.json"
            write_receipt(receipt, ["python3", "billing_agent.py"])
            payload = json.loads(receipt.read_text(encoding="utf-8"))
            payload["real_agent_verification"]["artifacts"]["policy_patch"]["relative_path"] = (
                ".agent-capsule/review-sessions/session-other-001/policy-patches/pkg.policy-patch.yaml"
            )
            receipt.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

            result = run_create_handoff(
                tmp,
                [
                    "--company",
                    "FounderCo",
                    "--output-root",
                    "handoffs",
                    "--readiness-receipt",
                    str(receipt),
                    "--",
                    "python3",
                    "billing_agent.py",
                ],
            )

            self.assertNotEqual(result.returncode, 0)
            self.assertIn("artifact policy_patch must be from .agent-capsule/review-sessions/session-test-001/", result.stderr)


def run_preflight(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(PREFLIGHT_LOCAL_REVIEW), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_customer_pilot_doctor(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(CUSTOMER_PILOT_DOCTOR), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_start_local_review(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(START_LOCAL_REVIEW), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_start_local_evaluation(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(START_LOCAL_EVALUATION), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=20,
    )


def run_prepare_handoff(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(PREPARE_FOUNDER_HANDOFF), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_create_handoff(cwd: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [SUPPORTED_PYTHON, str(CREATE_FOUNDER_HANDOFF_PACKET), *args],
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_clone_to_proof(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(FOUNDER_CLONE_TO_PROOF), *args],
        cwd=ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_send_founder_review(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SEND_FOUNDER_REVIEW), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_send_founder_review_batch(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SEND_FOUNDER_REVIEW_BATCH), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_send_customer_pilot_review(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SEND_CUSTOMER_PILOT_REVIEW), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_send_customer_pilot_batch(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SEND_CUSTOMER_PILOT_BATCH), *args],
        cwd=ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_client_readiness(
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(CLIENT_READINESS_CHECK), *args],
        cwd=cwd or ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def run_enterprise_pilot_check(
    args: list[str],
    *,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(ENTERPRISE_PILOT_CHECK), *args],
        cwd=ROOT,
        env=shell_env(env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def current_git_commit() -> str:
    result = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return result.stdout.strip()


def write_receipt(
    path: Path,
    command_parts: list[str],
    *,
    git_commit: str = "abc123",
    review_session: str = ".agent-capsule/review-sessions/session-test-001",
    summary_path: str = ".agent-capsule/readiness-summaries/session-test-001.real-agent-summary.json",
) -> None:
    path.write_text(
        json.dumps(
            {
                "agent_command": " ".join(command_parts),
                "agent_command_argv": command_parts,
                "company": "FounderCo",
                "gate": "scripts/client-readiness-check.sh",
                "generated_at": "2026-06-26T00:00:00Z",
                "git_commit": git_commit,
                "real_agent_verification": real_agent_verification(review_session),
                "real_agent_verification_summary": summary_path,
                "receipt_type": "agent_capsule.client_readiness_receipt",
                "receipt_version": 1,
                "status": "passed",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def write_reviewers_csv(path: Path, *, count: int) -> None:
    path.write_text(
        "slot,company,evaluator_name,role,evaluator_type\n"
        + "\n".join(
            reviewer_csv_row(index)
            for index in range(1, count + 1)
        )
        + "\n",
        encoding="utf-8",
    )


def write_weak_reviewers_csv(path: Path, *, count: int) -> None:
    path.write_text(
        "slot,company,evaluator_name,role,evaluator_type\n"
        + "\n".join(
            "founder-%03d,Company %03d,Founder %03d,Founder,founder" % (index, index, index)
            for index in range(1, count + 1)
        )
        + "\n",
        encoding="utf-8",
    )


def reviewer_csv_row(index: int) -> str:
    if index <= 10:
        return "founder-%03d,Company %03d,Founder %03d,Founder CEO,founder" % (index, index, index)
    if index <= 20:
        return "founder-%03d,Company %03d,Developer %03d,Platform engineer,developer" % (index, index, index)
    return "founder-%03d,Company %03d,Buyer %03d,Customer security buyer,security reviewer" % (index, index, index)


def write_fake_client_readiness(path: Path) -> None:
    path.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "python3 - \"$AGENT_CAPSULE_VERIFY_SUMMARY\" \"$AGENT_CAPSULE_READINESS_RECEIPT\" \"$AGENT_CAPSULE_PREFLIGHT_RECEIPT\" <<'PY'\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        "summary_path = Path(sys.argv[1])\n"
        "receipt_path = Path(sys.argv[2])\n"
        "preflight_path = Path(sys.argv[3])\n"
        "for path in [summary_path, receipt_path, preflight_path]:\n"
        "    path.parent.mkdir(parents=True, exist_ok=True)\n"
        "review_session = '.agent-capsule/review-sessions/session-test-001'\n"
        "payload = {\n"
        "    'summary_type': 'agent_capsule.real_agent_readiness_verification',\n"
        "    'summary_version': 1,\n"
        "    'status': 'passed',\n"
        "    'review_session_id': 'session-test-001',\n"
        "    'review_session_dir': review_session,\n"
        "    'trace_dir': review_session + '/traces',\n"
        "    'run_id': 'run_invoice_agent_001',\n"
        "    'package_id': 'evidence_run_invoice_agent_001',\n"
        "    'agent_command': 'python3 billing_agent.py',\n"
        "    'ci_command': 'python3 -m agent_capsule_cli ci check --policy agent-capsule.policy.yaml --trace-dir ' + review_session + '/traces',\n"
        "    'artifacts': {\n"
        "        'evidence_package': {'relative_path': review_session + '/evidence/evidence.json', 'sha256': 'sha256:' + 'a' * 64},\n"
        "        'policy_patch': {'relative_path': review_session + '/policy-patches/evidence.policy-patch.yaml', 'sha256': 'sha256:' + 'b' * 64},\n"
        "        'customer_report': {'relative_path': review_session + '/customer-reports/evidence.customer-report.json', 'sha256': 'sha256:' + 'c' * 64},\n"
        "        'enterprise_trust_record': {'relative_path': review_session + '/trust-records/evidence.enterprise-trust-record.json', 'sha256': 'sha256:' + 'd' * 64},\n"
        "        'trace_claim': {'relative_path': review_session + '/trust-records/evidence.trace-claim.jwt', 'sha256': 'sha256:' + 'e' * 64},\n"
        "        'gateway_claim': {'relative_path': review_session + '/trust-records/evidence.gateway-claim.jwt', 'sha256': 'sha256:' + 'f' * 64},\n"
        "    },\n"
        "}\n"
        "preflight = {\n"
        "    'receipt_type': 'agent_capsule.local_review_preflight_receipt',\n"
        "    'receipt_version': 1,\n"
        "    'gate': 'scripts/preflight-local-review.sh',\n"
        "    'status': 'passed',\n"
        "}\n"
        "receipt = {\n"
        "    'receipt_type': 'agent_capsule.client_readiness_receipt',\n"
        "    'receipt_version': 1,\n"
        "    'generated_at': '2026-06-26T00:00:00Z',\n"
        "    'company': 'yc-batch',\n"
        "    'git_commit': 'abc123',\n"
        "    'agent_command': 'python3 billing_agent.py',\n"
        "    'agent_command_argv': ['python3', 'billing_agent.py'],\n"
        "    'gate': 'scripts/client-readiness-check.sh',\n"
        "    'status': 'passed',\n"
        "    'preflight_receipt': str(preflight_path),\n"
        "    'preflight': preflight,\n"
        "    'real_agent_verification': payload,\n"
        "    'real_agent_verification_summary': str(summary_path),\n"
        "}\n"
        "summary_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\\n', encoding='utf-8')\n"
        "preflight_path.write_text(json.dumps(preflight, indent=2, sort_keys=True) + '\\n', encoding='utf-8')\n"
        "receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + '\\n', encoding='utf-8')\n"
        "PY\n"
        "echo 'Client readiness gate passed.'\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def real_agent_verification(review_session: str) -> dict[str, object]:
    return {
        "summary_type": "agent_capsule.real_agent_readiness_verification",
        "summary_version": 1,
        "status": "passed",
        "review_session_id": "session-test-001",
        "review_session_dir": review_session,
        "trace_dir": f"{review_session}/traces",
        "run_id": "run_invoice_agent_001",
        "package_id": "evidence_run_invoice_agent_001",
        "agent_command": "python3 billing_agent.py",
        "ci_command": f"python3 -m agent_capsule_cli ci check --policy agent-capsule.policy.yaml --trace-dir {review_session}/traces",
        "artifacts": {
            "evidence_package": {
                "relative_path": f"{review_session}/evidence/evidence_run_invoice_agent_001.json",
                "sha256": "sha256:" + "a" * 64,
            },
            "policy_patch": {
                "relative_path": f"{review_session}/policy-patches/evidence_run_invoice_agent_001.policy-patch.yaml",
                "sha256": "sha256:" + "b" * 64,
            },
            "customer_report": {
                "relative_path": f"{review_session}/customer-reports/evidence_run_invoice_agent_001.customer-report.json",
                "sha256": "sha256:" + "c" * 64,
            },
            "enterprise_trust_record": {
                "relative_path": f"{review_session}/trust-records/evidence_run_invoice_agent_001.enterprise-trust-record.json",
                "sha256": "sha256:" + "d" * 64,
            },
            "trace_claim": {
                "relative_path": f"{review_session}/trust-records/evidence_run_invoice_agent_001.trace-claim.jwt",
                "sha256": "sha256:" + "e" * 64,
            },
            "gateway_claim": {
                "relative_path": f"{review_session}/trust-records/evidence_run_invoice_agent_001.gateway-claim.jwt",
                "sha256": "sha256:" + "f" * 64,
            },
        },
    }


if __name__ == "__main__":
    unittest.main()
