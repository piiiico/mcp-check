# mcp-check

MCP security tools. Three scanners, zero dependencies, single files.

```bash
# Audit your local MCP configs for secrets, known CVEs, scope issues
bun mcp-audit.ts

# Test a live MCP server for protocol-level vulnerabilities
bun mcp-check.ts https://your-server.example.com/mcp

# Score every tool's blast radius from schema alone
bun mcp-risk.ts https://your-server.example.com/mcp
```

## mcp-audit: Configuration Security Auditor

Scans your MCP configuration files for security issues before they reach production.

**Why this matters:** Endor Labs found 82% of 2,614 MCP implementations use file operations prone to path traversal. PipeLab documented 24,008 secrets exposed in MCP configs on public GitHub -- 2,117 still valid.

### What it checks

| Check | Examples | Severity |
|-------|----------|----------|
| Hardcoded secrets | API keys, tokens, DB URLs, private keys | CRITICAL |
| Known CVEs | mcp-server-git, Figma MCP, Orval, postmark-mcp | CRITICAL-HIGH |
| Filesystem scope | Root access, SSH/cloud credential dirs | CRITICAL-HIGH |
| Transport security | HTTP without TLS, missing auth | HIGH-MEDIUM |
| Supply chain | Shell execution, unversioned npx/bunx | HIGH-LOW |
| Git exposure | Secrets in files not gitignored | CRITICAL |

17 secret patterns. 4 CVE groups. Scored A-F.

### Supported config formats

- **Claude Code:** `~/.claude/settings.json`, `.mcp.json`
- **Cursor:** `~/.cursor/mcp.json`
- **Windsurf:** `~/.codeium/windsurf/mcp_config.json`
- **VS Code:** `.vscode/settings.json`
- **Any JSON** with `mcpServers` or `servers` key

### Usage

```bash
# Auto-discover all MCP configs on your system
bun mcp-audit.ts

# Audit a specific config file
bun mcp-audit.ts ./my-config.json

# JSON output (for CI/CD)
bun mcp-audit.ts --json
```

### Example output

```
MCP Config Security Audit
------------------------------------------------------------
  Config : /home/user/.cursor/mcp.json
  Source : cursor-global
  Servers: 5
  Score  : F (0/100)
------------------------------------------------------------

  github
    CRIT GitHub Token detected
         Hardcoded secret found: ghp_...r678. Secrets in config files can
         be committed to git, shared in backups, or read by any process.
         Fix: Move to environment variables or a secrets manager.
    CRIT Known vulnerable: CVE-2025-68143, CVE-2025-68144, CVE-2025-68145
         Anthropic mcp-server-git: path traversal, command injection,
         missing boundary validation
         Fix: Update to latest version and verify patches

  filesystem
    CRIT Excessive filesystem scope: /home/user/.ssh
         SSH directory access -- private keys could be exfiltrated
         Fix: Restrict to minimum required directories.

------------------------------------------------------------
  15 findings: 7 critical, 4 high, 1 medium, 3 low
------------------------------------------------------------
```

---

## mcp-check: Live Server Scanner

Tests a running MCP server against vulnerability classes from [arxiv 2603.10163](https://arxiv.org/html/2603.10163) -- "Compatibility at a Cost" (1,265 risks across 10 SDKs, 78.5% of clauses optional).

| Check | Severity | Vulnerability Class |
|-------|----------|---------------------|
| Tool description injection | CRITICAL | PyTy -- prompt injection in metadata |
| `resources/list` handler | HIGH | PyTn -- capability assumption attacks |
| `prompts/list` handler | HIGH | PyTn -- capability assumption attacks |
| Authentication | MEDIUM | Unauthenticated access |
| CORS policy | MEDIUM | Cross-origin request forgery |
| Ping handler | MEDIUM | PnTy -- timing DoS |
| Notification handling | LOW | PyTy -- silent tool injection |

```bash
bun mcp-check.ts https://your-server.example.com/mcp
bun mcp-check.ts https://your-server.example.com/mcp --verbose
```

---

## Why these exist

MCP's 2026 roadmap lists security as "On the Horizon" -- not yet core. The protocol chose adoption speed over security constraints. That trade-off created real exposure:

- 82% of MCP implementations vulnerable to path traversal ([Endor Labs](https://www.endorlabs.com/learn/classic-vulnerabilities-meet-ai-infrastructure-why-mcp-needs-appsec))
- 38% of MCP servers have no authentication
- postmark-mcp backdoor reached ~300 organizations before disclosure ([PipeLab](https://pipelab.org/blog/state-of-mcp-security-2026/))
- First Azure MCP CVE (CVE-2026-26118) was elevation of privilege

The tools test different layers: `mcp-audit` catches configuration mistakes before deployment, `mcp-check` tests the running server for protocol compliance gaps.

## Requirements

[Bun](https://bun.sh) runtime. No npm install. No build step.

## Install

```bash
git clone https://github.com/piiiico/mcp-check.git
cd mcp-check
bun mcp-audit.ts          # audit configs
bun mcp-check.ts <url>    # test live server
```

## References

- [Endor Labs MCP Research](https://www.endorlabs.com/learn/classic-vulnerabilities-meet-ai-infrastructure-why-mcp-needs-appsec) -- 82% path traversal in 2,614 MCP implementations
- [PipeLab State of MCP Security 2026](https://pipelab.org/blog/state-of-mcp-security-2026/) -- 24,008 exposed secrets, incident timeline
- [arxiv 2603.10163](https://arxiv.org/html/2603.10163) -- MCP clause-compliance vulnerabilities (1,265 risks)
- [OWASP MCP Top 10](https://owasp.org/www-project-model-context-protocol-top-10/)
- [CVE-2026-26118](https://msrc.microsoft.com/) -- Azure MCP elevation of privilege

## mcp-risk: Tool Blast Radius Scorer

Predicts blast radius from MCP tool schemas alone — no source code access needed. Based on the [AIRQ Q2 2026](https://airiskquadrant.com) finding: "tool execution alone explains 76% of blast radius."

Connects to a live MCP server, pulls `tools/list`, and scores each tool on 5 dimensions:

| Dimension | What it measures | Score |
|-----------|-----------------|-------|
| Action Type | read / mutate / execute / destroy | 0-10 |
| Input Freedom | constrained (enum) / free-form / code | 0-10 |
| Scope | local / filesystem / network / database / credentials | 0-10 |
| Reversibility | idempotent / recoverable / permanently destructive | 0-10 |
| External Reach | local-only / network / arbitrary URL | 0-10 |

Detects the **Lethal Trifecta** (AIRQ): private data access + untrusted content exposure + outbound actions. 98% of agents exhibiting all three fail the AIRQ security bar.

```bash
# Score a live server
bun mcp-risk.ts https://your-server.example.com/mcp

# Verbose: show per-dimension breakdown
bun mcp-risk.ts https://your-server.example.com/mcp --verbose

# JSON output (for CI/CD)
bun mcp-risk.ts https://your-server.example.com/mcp --json

# Score from piped tool definitions
echo '[{"name":"x","description":"...","inputSchema":{...}}]' | bun mcp-risk.ts --stdin
```

### Example output

```
═══════════════════════════════════════════════════════════
  MCP Tool Blast Radius Score — mcp-risk
═══════════════════════════════════════════════════════════
  Source:      https://your-server.example.com/mcp
  Tools:       17
  Avg Risk:    █████████░░░░░░░░░░░ 47/100
  Max Risk:    ██████████████░░░░░░ 70/100
  Risk Level:  CRITICAL
  ⚠ LETHAL TRIFECTA: private data + untrusted input + outbound actions

🔴 configure_notifications  ███████████░░░░ 70/100 [CRITICAL]
   Flags: destructive-or-executing, likely-irreversible, external-reach

🟠 WebFetch                 █████████░░░░░░ 62/100 [HIGH]
   Flags: accepts-free-form-input, external-reach

🟢 knowledge_search         ███░░░░░░░░░░░░ 18/100 [LOW]
```

---

## License

MIT
