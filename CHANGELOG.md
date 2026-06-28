# Changelog

All notable changes to Agent Capsule should be recorded here before a tagged release.

## Unreleased

- Added real-agent-first local review scripts that reject public `--example` usage.
- Added short-lived JWT handoff for the local review console.
- Added real-agent console behavior: empty runtime state by default, connected workspaces only from local review service runs.
- Added evidence package, policy patch, customer report, SHA-256 sidecars, and CI command display for review sessions.
- Added founder/customer handoff packet generation and strict founder feedback scoring.
- Added MIT license, security guidance, contribution guidance, support guidance, code of conduct, and GitHub issue/PR templates.

## Release Process

Before tagging a release:

1. Run `bash scripts/client-readiness-check.sh -- <real-agent-command>`.
2. Run package or component checks listed in `CONTRIBUTING.md`.
3. Confirm no raw private payloads, secrets, signed URLs, JWTs, or encrypted sidecars are committed.
4. Update this changelog with user-facing changes and migration notes.
