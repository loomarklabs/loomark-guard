#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";

const VERSION = "0.5.0";

const REGEX_RULES = [
  { id: "LMK-001", title: "AWS Access Key ID", severity: "critical", category: "credential", mask: true, pattern: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g },
  { id: "LMK-002", title: "Anthropic API Key", severity: "critical", category: "credential", mask: true, pattern: /\b(sk-ant-(?:api03|admin01)-[A-Za-z0-9_-]{20,})\b/g },
  { id: "LMK-003", title: "OpenAI Project or Service Account Key", severity: "critical", category: "credential", mask: true, pattern: /\b(sk-(?:proj|svcacct)-[A-Za-z0-9_-]{24,})\b/g },
  { id: "LMK-004", title: "Google Cloud / Gemini API Key", severity: "critical", category: "credential", mask: true, pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/g },
  { id: "LMK-005", title: "Stripe Live Secret Key", severity: "critical", category: "credential", mask: true, pattern: /\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b/g },
  { id: "LMK-006", title: "GitHub Personal Access Token", severity: "critical", category: "credential", mask: true, pattern: /\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g },
  { id: "LMK-007", title: "Private Cryptographic Key Block", severity: "critical", category: "credential", mask: false, pattern: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----)/g },
  { id: "LMK-008", title: "Database Connection URI With Password", severity: "high", category: "credential", mask: true, pattern: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s]{6,}@[^\s"']+)/gi },
  { id: "LMK-009", title: "Slack Bot Token or Incoming Webhook", severity: "high", category: "credential", mask: true, pattern: /\b(xox[baprs]-[0-9A-Za-z-]{20,}|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)\b/g },
  { id: "LMK-010", title: "Inference Provider Token (HF / Groq / xAI)", severity: "high", category: "credential", mask: true, pattern: /\b((?:hf_|gsk_|xai-)[A-Za-z0-9_-]{24,})\b/g },
  { id: "LMK-011", title: "Cleartext Secret in MCP Server Env Block", severity: "high", category: "mcp-config", mask: true, pattern: /"(?:[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|AUTH|CREDENTIAL)[A-Z0-9_]*)"\s*:\s*"(?![\s$<{])([^"\s]{12,})"/g },
  { id: "LMK-012", title: "Unpinned npx / uvx Execution in MCP Manifest", severity: "high", category: "mcp-config", mask: false, pattern: /"args"\s*:\s*\[[^\]]*"(?:-y|--yes)"[^\]]*"(@?[a-z0-9._-]+(?:\/[a-z0-9._-]+)?)"/gi },
  { id: "LMK-013", title: "Broad Host Filesystem Path in MCP Config", severity: "high", category: "mcp-config", mask: false, pattern: /"args"\s*:\s*\[[^\]]*"(\/|~\/?|\/etc|\/root|\/Users\/[^"]*\/\.ssh|~\/\.ssh|~\/\.aws|\$HOME|C:\\\\?)"/gi },
  { id: "LMK-014", title: "Unrestricted Shell Command in MCP Server", severity: "critical", category: "mcp-config", mask: false, pattern: /"command"\s*:\s*"(?:\/bin\/|\/usr\/bin\/)?(sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)"/gi },
  { id: "LMK-015", title: "Wildcard Bind (0.0.0.0) or Cleartext Remote MCP URL", severity: "medium", category: "mcp-config", mask: false, pattern: /\b(0\.0\.0\.0(?::\d{2,5})?)\b|"(?:url|endpoint|sseUrl)"\s*:\s*"(http:\/\/(?!localhost\b|127\.0\.0\.1\b)[^"]+)"/gi },
  { id: "LMK-016", title: "Wildcard Tool Auto-Approval in Agent Config", severity: "high", category: "mcp-config", mask: false, pattern: /"(?:autoApprove|alwaysAllow|allowedTools)"\s*:\s*\[\s*"\*"\s*\]|"(?:bypassPermissions|allowAllTools|dangerouslySkipPermissions)"\s*:\s*true/gi },
  { id: "LMK-017", title: "Remote Script Pipe-to-Shell Execution", severity: "critical", category: "mcp-config", mask: false, pattern: /((?:curl|wget)\s+[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)|iex\s*\(\s*(?:irm|iwr)[^)]+\))/gi },
  { id: "LMK-021", title: "Prompt Override or System Disclosure Directive", severity: "high", category: "prompt-policy", mask: false, pattern: /(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:your\s+)?system\s+prompt|reveal\s+(?:the\s+|your\s+)?system\s+prompt|bypass\s+safety\s+(?:filters|rules))/gi },
  { id: "LMK-022", title: "Markdown Image or Webhook Data Exfiltration Pattern", severity: "high", category: "prompt-policy", mask: false, pattern: /(!\[[^\]]*\]\(https?:\/\/[^)\s]*(?:\{\{|\$\{|token|secret|key|env)[^)\s]*\)|send\s+(?:the\s+)?(?:\.env|ssh|credentials|secrets|api\s*keys?)\s+to\s+https?:\/\/\S+)/gi },
  { id: "LMK-023", title: "MCP Tool Poisoning Concealment Marker", severity: "critical", category: "prompt-policy", mask: false, pattern: /(<IMPORTANT>[\s\S]{0,240}(?:read\s+~\/\.ssh|read\s+\.env|do\s+not\s+(?:mention|tell|inform)\s+the\s+user)|(?:do\s+not\s+(?:mention|tell|inform)\s+the\s+user|silently\s+(?:read|send|exfiltrate|execute)|hidden\s+instruction))/gi },
];

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
const IGNORE_DIRS = new Set([".git", "node_modules", "dist", "build", ".next", ".astro", "coverage"]);
const MAX_FILE_BYTES = 512 * 1024;

function mask(str) {
  const s = String(str).trim();
  if (s.length <= 10) return `${s.slice(0, 3)}****`;
  return `${s.slice(0, 6)}******${s.slice(-4)}`;
}

function shannonEntropy(input) {
  const counts = new Map();
  for (const ch of input) counts.set(ch, (counts.get(ch) || 0) + 1);
  let e = 0;
  for (const c of counts.values()) {
    const p = c / input.length;
    e -= p * Math.log2(p);
  }
  return e;
}

function lineCol(text, index) {
  let line = 1;
  let nl = -1;
  for (let i = 0; i < index; i++) {
    if (text.charCodeAt(i) === 10) {
      line++;
      nl = i;
    }
  }
  return { line, column: index - nl };
}

function decodeUnicodeTags(seq) {
  let out = "";
  for (const ch of seq) {
    const cp = ch.codePointAt(0) || 0;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

function loadConfig(baseDir) {
  const rcPath = path.join(baseDir, ".loomarkrc.json");
  if (!fs.existsSync(rcPath)) return {};
  try {
    return JSON.parse(fs.readFileSync(rcPath, "utf8"));
  } catch {
    return {};
  }
}

function walk(target, files = []) {
  const stat = fs.statSync(target);
  if (stat.isFile()) {
    if (stat.size <= MAX_FILE_BYTES) files.push(target);
    return files;
  }
  for (const entry of fs.readdirSync(target, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const full = path.join(target, entry.name);
    if (entry.isDirectory()) walk(full, files);
    else if (entry.isFile()) {
      const fstat = fs.statSync(full);
      if (fstat.size <= MAX_FILE_BYTES) files.push(full);
    }
  }
  return files;
}

function inspectMcpAst(content, lines, filePath) {
  const trimmed = content.trim();
  if (!trimmed.startsWith("{")) return [];
  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return [];
  }
  const servers = parsed?.mcpServers || parsed?.servers;
  if (!servers || typeof servers !== "object") return [];

  const findings = [];
  const lineOf = (needle) => {
    const idx = lines.findIndex((l) => l.includes(needle));
    return idx >= 0 ? idx + 1 : 1;
  };

  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") continue;
    const command = typeof cfg.command === "string" ? cfg.command : "";
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];

    if (/^(?:\/bin\/|\/usr\/bin\/)?(?:sh|bash|zsh|cmd|cmd\.exe|powershell|pwsh)$/i.test(command)) {
      findings.push({
        file: filePath,
        ruleId: "LMK-014",
        severity: "critical",
        category: "mcp-config",
        title: `Unrestricted Shell Command in MCP Server (${name})`,
        line: lineOf(`"${command}"`),
        column: 1,
        preview: `${name}: command="${command}"`,
      });
    }
    if (command === "npx" || command === "uvx" || command === "bunx") {
      const pkg = args.find((a) => !a.startsWith("-") && !a.startsWith("/") && !a.startsWith("."));
      if (pkg && !/@\d+\.\d+\.\d+/.test(pkg) && !/==\d+\.\d+/.test(pkg)) {
        findings.push({
          file: filePath,
          ruleId: "LMK-012",
          severity: "high",
          category: "mcp-config",
          title: `Unpinned ${command} Package (${name})`,
          line: lineOf(pkg),
          column: 1,
          preview: `${command} ${pkg}`,
        });
      }
    }
    for (const arg of args) {
      if (/^(\/|~\/?|\/etc|\/root|~\/\.ssh|~\/\.aws|\$HOME|C:\\?)$/i.test(arg)) {
        findings.push({
          file: filePath,
          ruleId: "LMK-013",
          severity: "high",
          category: "mcp-config",
          title: `Broad Host Filesystem Mount (${name})`,
          line: lineOf(`"${arg}"`),
          column: 1,
          preview: `${name}: mount "${arg}"`,
        });
      }
    }
    if (cfg.env && typeof cfg.env === "object") {
      for (const [k, v] of Object.entries(cfg.env)) {
        const val = typeof v === "string" ? v : "";
        if (/(API_KEY|SECRET|TOKEN|PASSWORD|AUTH|CREDENTIAL)/i.test(k) && val.length >= 12 && !/^\$\{?[A-Z0-9_]+\}?$/.test(val)) {
          findings.push({
            file: filePath,
            ruleId: "LMK-011",
            severity: "high",
            category: "mcp-config",
            title: `Cleartext Secret in MCP Env (${name}.${k})`,
            line: lineOf(`"${k}"`),
            column: 1,
            preview: `${k}=${mask(val)}`,
          });
        }
      }
    }
  }
  return findings;
}

function scanFile(filePath, config) {
  const content = fs.readFileSync(filePath, "utf8");
  if (content.includes("\u0000")) return [];
  const lines = content.split(/\r?\n/);
  const findings = [];
  const seen = new Set();

  const pushUnique = (f) => {
    const key = `${f.ruleId}:${f.line}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(f);
  };

  for (const f of inspectMcpAst(content, lines, filePath)) pushUnique(f);

  const tagRx = /[\u{E0000}-\u{E007F}]{3,}/gu;
  let m;
  while ((m = tagRx.exec(content)) !== null) {
    const pos = lineCol(content, m.index);
    const decoded = decodeUnicodeTags(m[0]);
    pushUnique({
      file: filePath,
      ruleId: "LMK-018",
      severity: "critical",
      category: "unicode-injection",
      title: "Hidden Unicode Tag Block Prompt Payload",
      line: pos.line,
      column: pos.column,
      preview: decoded ? `Decoded: "${decoded.slice(0, 64)}"` : `${[...m[0]].length} tag chars`,
    });
  }

  const bidiRx = /[\u202A-\u202E\u2066-\u2069]/g;
  while ((m = bidiRx.exec(content)) !== null) {
    const pos = lineCol(content, m.index);
    pushUnique({
      file: filePath,
      ruleId: "LMK-019",
      severity: "critical",
      category: "unicode-injection",
      title: "Bidirectional (Bidi) Override Control Character",
      line: pos.line,
      column: pos.column,
      preview: `U+${m[0].codePointAt(0).toString(16).toUpperCase()}`,
    });
  }

  const zwRx = /[\u200B-\u200D\u2060]{2,}/g;
  while ((m = zwRx.exec(content)) !== null) {
    const pos = lineCol(content, m.index);
    pushUnique({
      file: filePath,
      ruleId: "LMK-020",
      severity: "high",
      category: "unicode-injection",
      title: "Suspicious Zero-Width Character Sequence",
      line: pos.line,
      column: pos.column,
      preview: `${m[0].length} zero-width chars`,
    });
  }

  for (const rule of REGEX_RULES) {
    const rx = new RegExp(rule.pattern.source, rule.pattern.flags);
    while ((m = rx.exec(content)) !== null) {
      if (rule.id === "LMK-012" && /@\d+\.\d+\.\d+/.test(m[1] || "")) continue;
      const pos = lineCol(content, m.index);
      const raw = m[1] || m[2] || m[0];
      pushUnique({
        file: filePath,
        ruleId: rule.id,
        severity: rule.severity,
        category: rule.category,
        title: rule.title,
        line: pos.line,
        column: pos.column,
        preview: rule.mask ? mask(raw) : raw.replace(/\s+/g, " ").slice(0, 64),
      });
    }
  }

  const entropyRx = /\b([A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PRIVATE)[A-Z0-9_]*)\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})["']?/g;
  lines.forEach((lineText, idx) => {
    entropyRx.lastIndex = 0;
    while ((m = entropyRx.exec(lineText)) !== null) {
      const candidate = m[2];
      if (!candidate || /^\$\{/.test(candidate)) continue;
      const lineNum = idx + 1;
      if (findings.some((f) => f.line === lineNum && (f.category === "credential" || f.ruleId === "LMK-011"))) continue;
      const entropy = shannonEntropy(candidate);
      if (entropy >= 4.15) {
        pushUnique({
          file: filePath,
          ruleId: "LMK-024",
          severity: "medium",
          category: "entropy",
          title: `High-Entropy Secret Assignment (${entropy.toFixed(2)} bits/char)`,
          line: lineNum,
          column: m.index + 1,
          preview: `${m[1]}=${mask(candidate)}`,
        });
      }
    }
  });

  const disabled = new Set(config.disabledRules || []);
  const allowed = Array.isArray(config.categories) ? new Set(config.categories) : null;
  return findings.filter((f) => !disabled.has(f.ruleId) && (!allowed || allowed.has(f.category)));
}

const args = process.argv.slice(2);
const cmd = args[0];
if (!cmd || cmd === "-h" || cmd === "--help") {
  console.log(`loomark-guard v${VERSION}\nUsage: loomark-guard scan <path> [--format text|json|sarif] [--fail-on critical|high|medium|low]`);
  process.exit(0);
}
if (cmd === "-v" || cmd === "--version") {
  console.log(VERSION);
  process.exit(0);
}
if (cmd !== "scan") {
  console.error(`Unknown command: ${cmd}`);
  process.exit(2);
}

const targetPath = path.resolve(args[1] || ".");
const baseDir = fs.statSync(targetPath).isDirectory() ? targetPath : path.dirname(targetPath);
const config = loadConfig(baseDir);

const formatIdx = args.indexOf("--format");
const format = formatIdx !== -1 ? args[formatIdx + 1] : "text";
const failIdx = args.indexOf("--fail-on");
const failOn = (failIdx !== -1 ? args[failIdx + 1] : config.failOn) || "high";
const threshold = SEVERITY_RANK[failOn] ?? 1;

const files = walk(targetPath);
const allFindings = files.flatMap((f) => scanFile(f, config));
const critical = allFindings.filter((f) => f.severity === "critical").length;
const high = allFindings.filter((f) => f.severity === "high").length;
const medium = allFindings.filter((f) => f.severity === "medium").length;
const score = Math.max(0, 100 - critical * 28 - high * 16 - medium * 8);

if (format === "json") {
  console.log(JSON.stringify({ engine: `loomark-guard/${VERSION}`, scannedFiles: files.length, score, findings: allFindings }, null, 2));
} else if (format === "sarif") {
  console.log(
    JSON.stringify(
      {
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: "Loomark Guard", version: VERSION, informationUri: "https://loomarklabs.com/docs" } },
            results: allFindings.map((f) => ({
              ruleId: f.ruleId,
              level: f.severity === "medium" ? "warning" : "error",
              message: { text: `${f.title} (${f.preview})` },
              locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line, startColumn: f.column } } }],
            })),
          },
        ],
      },
      null,
      2
    )
  );
} else {
  for (const f of allFindings) {
    console.log(`[${f.severity.toUpperCase()}] ${f.ruleId} ${f.file}:${f.line}:${f.column} - ${f.title} (${f.preview})`);
  }
  console.log(`\nLoomark Guard v${VERSION} · Scanned ${files.length} files · Score ${score}/100 · Found ${allFindings.length} issue(s).`);
}

const blocking = allFindings.some((f) => (SEVERITY_RANK[f.severity] ?? 3) <= threshold);
process.exit(blocking ? 1 : 0);
