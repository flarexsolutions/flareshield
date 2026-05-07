# Configuration Guide

All settings live in `config/flareshield.php`. Run
`php artisan vendor:publish --tag=flareshield-config` after install to
make a local copy.

## `enabled`
Master kill-switch. When `false`, every public method short-circuits to a
passing `ScanResult`. Useful for incident response, never for normal use.

## `level`
Selects an entry from `thresholds`. Built-in levels:

| Level | Flag ≥ | Block ≥ |
| --- | --- | --- |
| `lenient` | 60 | 90 |
| `balanced` (default) | 40 | 70 |
| `strict` | 25 | 50 |
| `enterprise` | 20 | 45 |

Override the table to fine-tune.

## `scanners`
Ordered list of scanner FQCNs. Add custom scanners here. Removing a scanner
disables it entirely.

## `output_validators`
Same idea, but for AI outputs. Any class implementing
`FlareX\FlareShield\Contracts\OutputValidator` is valid.

## `rag`
RAG sanitization knobs:

- `enabled` — master switch.
- `strip_html_comments` — remove `<!-- ... -->`.
- `strip_invisible` — remove zero-width / unicode-tag characters.
- `neutralize_imperatives` — quote attack-style imperatives.
- `max_document_chars` — truncate beyond this.
- `wrap_with_fence` / `fence_open` / `fence_close` — wrap document in clearly labeled fence.

## `tools`
- `default_mode` — `allow` or `deny` for tools not in either list.
- `allow` — explicit allow list (supports `namespace.*` wildcards).
- `deny` — always denied.
- `require_confirmation` — `toolRequiresConfirmation()` returns true for these.

## `allowlist` / `denylist`
Patterns evaluated by `HeuristicScanner`. Either literal strings (case-insensitive
substring match) or PCRE patterns (string starting with `/`).

## `weights`
Per-scanner multiplier feeding the risk engine. Range 0..100.

## `logging`
- `enabled`, `channel` — standard Laravel log routing.
- `log_payloads` — include the original input in the log entry. Off by default.
- `truncate_at` — max chars to log when payloads enabled.

## `agents`
Per-agent override map. Any subset of the keys above can be overridden:

```php
'agents' => [
    'support-bot' => [
        'level'     => 'strict',
        'denylist'  => ['/refund all customers/i'],
        'tools'     => ['default_mode' => 'deny', 'allow' => ['orders.read']],
    ],
],
```

Activate via `FlareShield::for('support-bot')->scanPrompt(...)`.
