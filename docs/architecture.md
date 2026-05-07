# FlareShield Architecture

FlareShield is built around a small set of orthogonal abstractions wired
together by Laravel's container.

## Pipeline

```
                ┌───────────────────────────────────────────────┐
                │                FlareShield (Manager)          │
                │                                               │
   prompt ─────►│  scanPrompt() ─► [Scanner...]  ─► RiskEngine  │──► ScanResult
                │                          │                    │
                │                     Threat[]                  │
                │                                               │
   output ─────►│  scanOutput() ─► [OutputValidator...] ─► RE   │──► ScanResult
                │                                               │
   document ───►│  sanitizeDocument() ─► Scanner[] + Sanitizer  │──► ScanResult
                │                                               │
   tool call ──►│  authorizeTool() ─► ToolPolicy                │──► bool / Exception
                └───────────────────────────────────────────────┘
                                     │
                       ┌─────────────┴─────────────┐
                       ▼                           ▼
                AttackLogger                  EventDispatcher
              (PSR-3 channel)         (PromptScanned, ThreatDetected, …)
```

## Key Abstractions

| Abstraction | Purpose | Default impl |
| --- | --- | --- |
| `Scanner` | Extract zero-or-more `Threat`s from input | 8 built-in scanners |
| `RiskEngine` | Aggregate `Threat[]` → score + verdict | `DefaultRiskEngine` (noisy-OR) |
| `OutputValidator` | Inspect AI output | `OutputValidator` |
| `ToolPolicy` | Authorize tool calls | `ToolPermissionPolicy` |
| `AttackLogger` | Persist results | `DefaultAttackLogger` (PSR-3) |
| `RagSanitizer` | Defang untrusted documents | Built-in |

All bindings live in `FlareShieldServiceProvider`. Override any of them by
binding your own implementation in your application's service provider.

## Scoring Strategy

Each `Threat` carries a `Severity` (Info..Critical, 5..95). Each scanner
has a configurable weight. The `DefaultRiskEngine` combines threats using
the **noisy-OR** formula:

$$ P = 1 - \prod_i (1 - p_i) $$

where $p_i = \frac{\text{severity}_i}{100} \cdot \frac{\text{weight}_i}{100}$.
This avoids the additive blow-up of naive summation while still escalating
the score when many independent signals fire.

The verdict (`pass` / `flag` / `block`) is then derived from the configured
thresholds for the active security level.

## Trust Boundaries

FlareShield treats the following surfaces as **untrusted** by default:

- end-user prompts (`surface=prompt`)
- retrieved RAG documents (`surface=rag`)
- tool execution results (`surface=tool_result`)
- AI-generated outputs (`surface=output`)

Each surface routes through a different entry point on the `FlareShield`
manager so you can apply different policies. This is the package's
implementation of **prompt isolation** and **memory isolation** — the
LLM never sees raw untrusted text without it being scanned and fenced.

## Extension Points

- Add a scanner: implement `Scanner` and register it under `flareshield.scanners`.
- Replace the risk engine: bind `RiskEngine` in the container.
- Replace the tool policy: bind `ToolPolicy`.
- Replace the logger: bind `AttackLogger`.
- Listen to `ThreatDetected` to forward into Pulse / Sentry / SIEM.
