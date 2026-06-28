#!/usr/bin/env python3
"""Validate that a local review command created a usable Agent Capsule trace."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path
from typing import Any

USEFUL_COMPONENT_TYPES = {"model_call", "tool_call"}
SECRET_WORDS = ("key", "token", "secret", "password", "credential")


def _load(path: str) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _trace_path(trace_dir: str, trace_id: str) -> Path:
    return Path(trace_dir) / "metadata" / ("%s.json" % trace_id)


def _load_trace(trace_dir: str, trace_id: str) -> dict[str, Any]:
    return json.loads(_trace_path(trace_dir, trace_id).read_text(encoding="utf-8"))


def _quality(trace: dict[str, Any]) -> dict[str, Any]:
    spans = [span for span in trace.get("spans", []) if isinstance(span, dict)]
    useful_spans = [
        span
        for span in spans
        if span.get("component_type") in USEFUL_COMPONENT_TYPES
    ]
    useful_with_destination = [
        span
        for span in useful_spans
        if span.get("destination_id")
    ]
    useful_with_data = [
        span
        for span in useful_spans
        if span.get("data_classes")
    ]
    destinations = [
        destination
        for destination in trace.get("destinations", [])
        if isinstance(destination, dict)
    ]
    destinations_with_data = [
        destination
        for destination in destinations
        if destination.get("observed_data_classes")
    ]
    data_classes = sorted({
        str(data_class)
        for span in useful_spans
        for data_class in (span.get("data_classes") or [])
        if str(data_class)
    }.union({
        str(data_class)
        for destination in destinations
        for data_class in (destination.get("observed_data_classes") or [])
        if str(data_class)
    }))
    component_types = sorted({
        str(span.get("component_type"))
        for span in useful_spans
        if span.get("component_type")
    })
    return {
        "span_count": len(spans),
        "useful_span_count": len(useful_spans),
        "useful_with_destination_count": len(useful_with_destination),
        "useful_with_data_count": len(useful_with_data),
        "destination_count": len(destinations),
        "destination_data_count": len(destinations_with_data),
        "data_classes": data_classes,
        "component_types": component_types,
        "valid": bool(
            useful_spans
            and useful_with_destination
            and useful_with_data
            and destinations
            and destinations_with_data
            and data_classes
        ),
    }


def _instrumentation_summary(quality: dict[str, Any]) -> list[str]:
    instrumentation = ["Agent Capsule SDK trace metadata"]
    component_types = set(quality["component_types"])
    if "model_call" in component_types:
        instrumentation.append("model call spans")
    if "tool_call" in component_types:
        instrumentation.append("tool call spans")
    instrumentation.append("destination metadata")
    instrumentation.append("observed data classes")
    return instrumentation


def _redact_entrypoint(value: str) -> str:
    try:
        parts = shlex.split(value)
    except ValueError:
        parts = value.split()
    redacted: list[str] = []
    redact_next = False
    for part in parts:
        lower = part.lower()
        if redact_next:
            redacted.append("[redacted]")
            redact_next = False
            continue
        if "=" in part:
            key, _separator, raw_value = part.partition("=")
            if any(word in key.lower() for word in SECRET_WORDS) and raw_value:
                redacted.append("%s=[redacted]" % key)
                continue
        redacted.append(part)
        if lower.startswith("--") and any(word in lower for word in SECRET_WORDS):
            redact_next = True
    return " ".join(redacted)


def _entrypoint_source_file(value: str) -> str:
    try:
        parts = shlex.split(value)
    except ValueError:
        parts = value.split()
    if not parts:
        return "local agent command"

    command = Path(parts[0]).name.lower()
    script_runners = {
        "python",
        "python3",
        "node",
        "nodejs",
        "deno",
        "bun",
        "tsx",
        "ts-node",
        "ruby",
    }
    if command in script_runners:
        index = 1
        while index < len(parts):
            part = parts[index]
            if part == "--":
                index += 1
                break
            if part in {"-m", "--module"} and index + 1 < len(parts):
                return "%s module %s" % (parts[0], parts[index + 1])
            if part == "-c":
                return "inline command"
            if part.startswith("-"):
                index += 1
                continue
            break
        if index < len(parts):
            return parts[index]
        return "local agent command"

    if command == "go" and len(parts) >= 3 and parts[1] == "run":
        for part in parts[2:]:
            if not part.startswith("-"):
                return part
        return "go run"

    if command == "cargo" and len(parts) >= 2 and parts[1] == "run":
        return "cargo run"

    return parts[0]


def _tag_real_agent(trace_dir: str, trace_id: str, entrypoint: str, quality: dict[str, Any]) -> None:
    path = _trace_path(trace_dir, trace_id)
    trace = json.loads(path.read_text(encoding="utf-8"))
    redacted_entrypoint = _redact_entrypoint(entrypoint)
    trace["agent_under_test"] = {
        "execution_mode": "real_agent",
        "evaluation_path": "customer_real_agent",
        "language": str(trace.get("language") or "unknown"),
        "source_file": _entrypoint_source_file(redacted_entrypoint),
        "entrypoint": redacted_entrypoint,
        "instrumentation": _instrumentation_summary(quality),
        "scenario_id": "single_run",
    }
    path.write_text(json.dumps(trace, indent=2, sort_keys=True), encoding="utf-8")


def main(argv: list[str]) -> int:
    if len(argv) not in {4, 6}:
        print(
            "Usage: validate-local-review-trace.py <before-traces.json> <after-traces.json> <trace-dir> [--tag-real-agent <entrypoint>]",
            file=sys.stderr,
        )
        return 2
    tag_entrypoint = None
    if len(argv) == 6:
        if argv[4] != "--tag-real-agent" or not argv[5]:
            print("Invalid optional arguments. Expected: --tag-real-agent <entrypoint>", file=sys.stderr)
            return 2
        tag_entrypoint = argv[5]

    before = _load(argv[1])
    after = _load(argv[2])
    trace_dir = argv[3]
    before_ids = {item.get("trace_id") for item in before.get("traces", [])}
    new_traces = [
        item
        for item in after.get("traces", [])
        if item.get("trace_id") not in before_ids
    ]
    evaluated = []
    for item in new_traces:
        trace_id = str(item.get("trace_id") or "")
        if not trace_id:
            continue
        try:
            trace = _load_trace(trace_dir, trace_id)
        except Exception:
            continue
        quality = _quality(trace)
        evaluated.append((item, quality))
    usable = [(item, quality) for item, quality in evaluated if quality["valid"]]

    if usable:
        latest, quality = sorted(usable, key=lambda pair: pair[0].get("created_at", ""), reverse=True)[0]
        if tag_entrypoint:
            _tag_real_agent(trace_dir, str(latest["trace_id"]), tag_entrypoint, quality)
        print(
            "Validated new Agent Capsule trace: {agent_name} {run_id} spans={span_count} model_tool_spans={useful_spans} destinations={destinations} data_classes={data_classes}".format(
                agent_name=latest.get("agent_name", "agent"),
                run_id=latest.get("run_id", "run"),
                span_count=latest.get("span_count", 0),
                useful_spans=quality["useful_span_count"],
                destinations=quality["destination_count"],
                data_classes=",".join(quality["data_classes"]) or "none",
            )
        )
        return 0

    print("The agent command completed, but it did not create a new usable Agent Capsule trace.", file=sys.stderr)
    print("Trace store checked: %s" % trace_dir, file=sys.stderr)
    if new_traces:
        print("New traces found, but they are missing required real-agent instrumentation:", file=sys.stderr)
        for item, quality in evaluated:
            print(
                "- {agent_name} {run_id} spans={span_count} model_tool_spans={useful_spans} destinations={destinations} destination_data={destination_data} data_classes={data_classes}".format(
                    agent_name=item.get("agent_name", "agent"),
                    run_id=item.get("run_id", "run"),
                    span_count=item.get("span_count", 0),
                    useful_spans=quality["useful_span_count"],
                    destinations=quality["destination_count"],
                    destination_data=quality["destination_data_count"],
                    data_classes=",".join(quality["data_classes"]) or "none",
                ),
                file=sys.stderr,
            )
    else:
        print("No new trace metadata files were created by this command.", file=sys.stderr)
    print("", file=sys.stderr)
    print("Do not switch to --example for founder or customer review.", file=sys.stderr)
    print(
        "Instrument the agent with the SDK, initialize Capsule, and wrap at least one model/tool call with destination metadata and observed data classes.",
        file=sys.stderr,
    )
    print(
        'Quick check: PYTHONPATH="cli/src:$PYTHONPATH" python3 -m agent_capsule_cli trace list --trace-dir "%s"'
        % trace_dir,
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
