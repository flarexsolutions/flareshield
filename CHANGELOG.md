# Changelog

All notable changes to `flarex/flareshield` are documented here.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
and [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.0.0] - 2026-05-07

### Added
- Initial public release.
- Heuristic, role-override, system-prompt-leak, encoded-payload,
  HTML/Markdown, hidden-instruction, indirect-injection and multilingual scanners.
- `DefaultRiskEngine` with noisy-OR scoring and four configurable security levels.
- `RagSanitizer` for indirect-prompt-injection defense.
- `OutputValidator` (system-prompt echo, secret leakage, exfil image, unsafe HTML).
- `ToolPermissionPolicy` with allow/deny/confirmation lists and wildcard support.
- `ProtectAiPrompt` and `ProtectAiOutput` middleware with per-agent scoping.
- `FlareShield` facade and per-agent `for()` scoping.
- Events: `PromptScanned`, `OutputScanned`, `ThreatDetected`, `ToolCallBlocked`.
- Comprehensive unit + feature test suite (Orchestra Testbench).
