# Changelog

## 0.5.0 - 2026-12-23
- Expanded deterministic rule set to 24 checks (`LMK-001` through `LMK-024`).
- Added JSON AST auditing for `mcpServers` / `servers` blocks (unpinned `npx`/`uvx`/`bunx`, raw shell commands, host root mounts, cleartext env tokens, wildcard auto-approval).
- Added Plane 14 Unicode Tag (`U+E0000-U+E007F`) hidden prompt decoder, CVE-2021-42574 Bidi override detector, and zero-width sequence detector.
- Added `.loomarkrc.json` policy loading, `--fail-on` severity threshold, and 0-100 health score output.

## 0.4.2 - 2026-12-18
- Released standalone zero-dependency ESM CLI with `text`, `json`, and SARIF 2.1.0 formatters.
- Paired CLI engine with the stateless Cloudflare edge endpoint (`POST https://loomarklabs.com/api/v1/scan`).

## 0.3.0 - 2026-11-29
- Added Shannon entropy fallback (`>= 4.15 bits/char`) and initial `.cursor/mcp.json` checks.

## 0.2.0 - 2026-11-08
- Initial provider credential fingerprints for AWS, Anthropic, OpenAI, Google Cloud, Stripe, GitHub, PEM keys, and database URIs.
