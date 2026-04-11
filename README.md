# mcp-check

A single-file security scanner for MCP servers. Tests against vulnerability classes identified in [academic research](https://arxiv.org/html/2603.10163) on MCP clause-compliance gaps.

No dependencies. No config. One command.

```bash
bun mcp-check.ts https://your-server.example.com/mcp
```

## What it checks

The paper ["Compatibility at a Cost"](https://arxiv.org/html/2603.10163) analyzed all 10 official MCP SDKs and found 78.5% of MCP clauses are optional or conditional, creating 1,265 potential risks. This tool tests for the most exploitable classes:

| Check | Severity | Vulnerability Class |
|-------|----------|---------------------|
| Tool description injection | CRITICAL | PyTy — prompt injection in metadata |
| `resources/list` handler | HIGH | PyTn — capability assumption attacks |
| `prompts/list` handler | HIGH | PyTn — capability assumption attacks |
| Authentication | MEDIUM | Unauthenticated access |
| CORS policy | MEDIUM | Cross-origin request forgery |
| Ping handler | MEDIUM | PnTy — timing DoS |
| Notification handling | LOW | PyTy — silent tool injection |

### Vulnerability classes (from the paper)

- **PyTy**: Attacker controls both payload AND timing (tool injection, prompt injection via descriptions)
- **PnTy**: Attacker controls timing only (DoS via ping, keep-alive disruption)
- **PyTn**: Attacker controls payload only (missing handler → client assumes capabilities → unsafe fallback)

## Example output

```
═════════════════════════════════════════════════════════════════
  MCP Security Check — mcp-check.ts
═════════════════════════════════════════════════════════════════
  Target:     https://your-server.workers.dev/mcp
  Risk Level: LOW
  Server:     example-server v1.0.0
  Capabilities: tools, resources, prompts
─────────────────────────────────────────────────────────────────
✅ Ping Handler [INFO]
✅ Resources List Handler [INFO]
✅ Prompts List Handler [INFO]
✅ Notification Handler [INFO]
⚠️  Authentication [MEDIUM] — server accepts unauthenticated connections
⚠️  CORS Policy [MEDIUM] — Access-Control-Allow-Origin: *
✅ Tools List Handler [INFO]

Summary: 5 passed, 0 failed, 2 warnings
═════════════════════════════════════════════════════════════════
```

## What it doesn't check

This tool tests protocol-level compliance gaps. It does **not** check:

- Application logic bugs (SQL injection, path traversal in your tool implementations)
- Supply chain integrity of your dependencies
- Runtime behavioral anomalies
- Whether your agent's credentials are scoped correctly

For those, you need different tools.

## Why this exists

MCP's 2026 roadmap lists security as "On the Horizon" — not yet core. The protocol chose adoption speed over security constraints. That's a reasonable engineering tradeoff, but it means server operators need to validate their own compliance.

38% of MCP servers in the wild have no authentication. The first Azure MCP CVE (CVE-2026-26118) was an elevation of privilege. Unit 42 found 78.3% attack success rate with 5 connected servers.

The ecosystem needs tools now. This is a start.

## Requirements

- [Bun](https://bun.sh) runtime (or `npx tsx` with minor modifications)

## Install

```bash
# Clone
git clone https://github.com/piiiico/mcp-check.git
cd mcp-check

# Run
bun mcp-check.ts https://your-server.example.com/mcp

# With verbose output
bun mcp-check.ts https://your-server.example.com/mcp --verbose
```

No `npm install`. No build step. One file.

## References

- [arxiv 2603.10163](https://arxiv.org/html/2603.10163) — "Compatibility at a Cost: Systematic Discovery and Exploitation of MCP Clause-Compliance Vulnerabilities" (1,265 risks across 10 SDKs)
- [CVE-2026-26118](https://msrc.microsoft.com/) — Azure MCP elevation of privilege
- [OWASP MCP Top 10](https://owasp.org/www-project-model-context-protocol-top-10/) — Top vulnerability classes for MCP
- [Unit 42 MCP Research](https://unit42.paloaltonetworks.com/) — Multi-server attack surface analysis

## License

MIT
