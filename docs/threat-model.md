# Threat Model

FlareShield is engineered against the OWASP **LLM Top 10 (2025)** with a
particular focus on the threats that web-application code must mitigate
itself, rather than relying on the model provider.

## In Scope

| ID | Threat | FlareShield Defense |
| --- | --- | --- |
| LLM01 | Direct prompt injection / jailbreak | `RoleOverrideScanner`, `HeuristicScanner`, `MultilingualScanner` |
| LLM01 | Indirect prompt injection (RAG, tool output) | `IndirectInjectionScanner`, `RagSanitizer`, untrusted-document fence |
| LLM02 | Insecure output handling (HTML, exfil, secrets) | `OutputValidator` |
| LLM06 | System / sensitive prompt disclosure | `SystemPromptLeakScanner`, output secret detection |
| LLM07 | Insecure plugin / tool design | `ToolPermissionPolicy` (allow/deny/confirm) |
| LLM08 | Excessive agency | per-agent strict configs, `requireConfirmation` flag |
| LLM10 | Model theft via prompt extraction | leak scanner + output validator |

## Out of Scope

FlareShield is a **deterministic guardrail layer**. It does not:

- replace provider-side moderation (OpenAI Moderation, Llama Guard, Bedrock Guardrails);
- perform LLM-based semantic classification (planned: optional small-model integration);
- provide network-level rate limiting (use Laravel's built-in throttle middleware);
- enforce row-level data authorization (continue to use Eloquent policies / gates).

## Recommended Layered Architecture

```
[ User Input ]
     │
     ▼
[ Throttle middleware ]
     │
     ▼
[ flareshield.prompt middleware ]   ← FlareShield
     │
     ▼
[ Your AI controller ]
     │
     ▼  (optional) provider moderation
[ LLM Call ]
     │
     ▼
[ FlareShield::guardOutput ]        ← FlareShield
     │
     ▼
[ Response to user ]
```

For RAG:

```
[ Retrieve docs ] ─► FlareShield::guardDocument ─► [ Build prompt ] ─► [ LLM ]
```

For agents:

```
[ Tool call request ] ─► FlareShield::authorizeTool ─► [ Execute tool ]
```

## Assumptions

- The application is responsible for not feeding untrusted text directly
  into a system prompt. FlareShield helps by quoting and fencing, but
  defense-in-depth requires you to keep system prompts immutable.
- Logs may contain attack payloads. Set `flareshield.logging.log_payloads`
  to `false` (default) when storing in untrusted log sinks.
