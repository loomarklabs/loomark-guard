# Loomark Guard

Fast, zero-dependency static scanner for repositories shipping AI agents, MCP tool servers, and cloud credentials. Built and maintained by [Loomark Labs LLC](https://loomarklabs.com).

- **Live workbench**: https://loomarklabs.com/scanner
- **Stateless edge API**: `POST https://loomarklabs.com/api/v1/scan`
- **Security research notes**: https://loomarklabs.com/research

## What It Catches (`v0.5.0`, 24 Rules)

| Rule Range | Category | Coverage |
| --- | --- | --- |
| `LMK-001`..`LMK-010` | `credential` | AWS IAM, Anthropic, OpenAI, Google Cloud/Gemini, Stripe, GitHub PATs, PEM keys, DB URIs, Slack, HF/Groq/xAI |
| `LMK-011`..`LMK-017` | `mcp-config` | JSON AST checks for `mcp.json`: cleartext `env` tokens, unpinned `npx -y` / `uvx`, host root mounts, raw shell commands, `0.0.0.0` / cleartext SSE, wildcard `autoApprove` |
| `LMK-018`..`LMK-020` | `unicode-injection` | Plane 14 Unicode Tag (`U+E0000-U+E007F`) hidden prompt decoder, CVE-2021-42574 Bidi overrides, zero-width sequences |
| `LMK-021`..`LMK-023` | `prompt-policy` | System prompt overrides, markdown image/webhook exfiltration, MCP tool-poisoning concealment markers |
| `LMK-024` | `entropy` | Shannon entropy scoring (`>= 4.15 bits/char`) on secret-like assignments |

## Quickstart

Requires Node.js 18+.

```bash
# Run directly from the standalone CLI
curl -fsSL https://loomarklabs.com/cli/loomark-guard.mjs -o loomark-guard.mjs
node loomark-guard.mjs scan . --fail-on high

# Output SARIF 2.1.0 for GitHub Code Scanning
node loomark-guard.mjs scan . --format sarif > guard.sarif

# Output JSON with 0-100 health score
node loomark-guard.mjs scan . --format json
```

## Policy Configuration (`.loomarkrc.json`)

Place a `.loomarkrc.json` in your repository root:

```json
{
  "failOn": "high",
  "categories": ["credential", "mcp-config", "unicode-injection", "prompt-policy", "entropy"],
  "disabledRules": []
}
```

## GitHub Actions

```yaml
name: loomark-guard
on: [pull_request]

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: Scan credentials, MCP configs, and Unicode payloads
        run: |
          curl -fsSL https://loomarklabs.com/cli/loomark-guard.mjs -o loomark-guard.mjs
          node loomark-guard.mjs scan . --fail-on high --format sarif > guard.sarif
```

## Development & Tests

```bash
npm test
```

## License

MIT — Copyright (c) 2026 Loomark Labs LLC.
