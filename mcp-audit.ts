#!/usr/bin/env bun
/**
 * mcp-audit.ts — MCP Configuration Security Auditor
 *
 * Scans local MCP configuration files for security issues:
 * - Hardcoded secrets (API keys, tokens, passwords)
 * - Known vulnerable MCP server packages (CVE database)
 * - Excessive filesystem access scope
 * - Insecure transport configurations
 * - Overprivileged server configurations
 *
 * Supports: Claude Code, Cursor, Windsurf, and generic MCP configs.
 *
 * Data sources:
 * - Endor Labs: 82% of 2,614 MCP servers have path traversal risk
 * - PipeLab: 24,008 secrets exposed in MCP configs on GitHub
 * - CVEs: mcp-server-git, Figma MCP, Orval, Azure MCP
 *
 * Usage:
 *   bun mcp-audit.ts                    # Auto-discover configs
 *   bun mcp-audit.ts ./config.json      # Specific file
 *   bun mcp-audit.ts --json             # JSON output
 *
 * No dependencies. Single file.
 */

import { existsSync, readFileSync } from "fs";
import { join, resolve, basename } from "path";
import { homedir } from "os";

// ─── Types ───────────────────────────────────────────────────────────────────

interface McpServerConfig {
  command?: string;
  args?: string[];
  env?: Record<string, string>;
  url?: string;
  type?: string;
  [key: string]: unknown;
}

interface McpConfigFile {
  path: string;
  source: string; // "claude-code", "cursor", "windsurf", "custom"
  servers: Record<string, McpServerConfig>;
}

interface Finding {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  server: string;
  title: string;
  detail: string;
  recommendation: string;
}

interface AuditResult {
  configFile: string;
  source: string;
  serversFound: number;
  findings: Finding[];
  score: string; // A-F
  scoreNumeric: number; // 0-100
}

// ─── Secret Patterns ─────────────────────────────────────────────────────────

const SECRET_PATTERNS: Array<{ name: string; pattern: RegExp; severity: "CRITICAL" | "HIGH" }> = [
  // OpenAI
  { name: "OpenAI API Key", pattern: /sk-[a-zA-Z0-9]{20,}/, severity: "CRITICAL" },
  { name: "OpenAI Project Key", pattern: /sk-proj-[a-zA-Z0-9_-]{20,}/, severity: "CRITICAL" },
  // Anthropic
  { name: "Anthropic API Key", pattern: /sk-ant-[a-zA-Z0-9_-]{20,}/, severity: "CRITICAL" },
  // AWS
  { name: "AWS Access Key", pattern: /AKIA[0-9A-Z]{16}/, severity: "CRITICAL" },
  { name: "AWS Secret Key", pattern: /(?:aws_secret|secret_key|AWS_SECRET)['":\s=]*[A-Za-z0-9/+=]{40}/, severity: "CRITICAL" },
  // Google
  { name: "Google API Key", pattern: /AIza[0-9A-Za-z_-]{35}/, severity: "CRITICAL" },
  { name: "Google OAuth", pattern: /[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com/, severity: "HIGH" },
  // GitHub
  { name: "GitHub Token", pattern: /gh[ps]_[A-Za-z0-9_]{36,}/, severity: "CRITICAL" },
  { name: "GitHub Fine-grained Token", pattern: /github_pat_[A-Za-z0-9_]{22,}/, severity: "CRITICAL" },
  // Stripe
  { name: "Stripe Secret Key", pattern: /sk_live_[0-9a-zA-Z]{24,}/, severity: "CRITICAL" },
  { name: "Stripe Restricted Key", pattern: /rk_live_[0-9a-zA-Z]{24,}/, severity: "CRITICAL" },
  // Database
  { name: "Database URL with credentials", pattern: /(?:postgres|mysql|mongodb|redis):\/\/[^:]+:[^@]+@/, severity: "CRITICAL" },
  // Generic
  { name: "Private Key", pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/, severity: "CRITICAL" },
  { name: "Bearer Token (hardcoded)", pattern: /Bearer [a-zA-Z0-9_\-.]{20,}/, severity: "HIGH" },
  // Slack
  { name: "Slack Token", pattern: /xox[bpors]-[0-9]{10,}-[a-zA-Z0-9-]+/, severity: "CRITICAL" },
  // Sendgrid
  { name: "SendGrid API Key", pattern: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/, severity: "CRITICAL" },
  // Twilio
  { name: "Twilio Auth Token", pattern: /(?:twilio|TWILIO)[_A-Z]*(?:TOKEN|SECRET|SID)['":\s=]*[a-f0-9]{32}/i, severity: "HIGH" },
  // Generic password in env
  { name: "Password in environment", pattern: /(?:PASSWORD|PASSWD|DB_PASS|SECRET_KEY|API_SECRET)['":\s=]+[^\s'"]{8,}/i, severity: "HIGH" },
];

// ─── Known Vulnerable Servers ────────────────────────────────────────────────

interface KnownVuln {
  match: (cmd: string, args: string[]) => boolean;
  cves: string[];
  severity: "CRITICAL" | "HIGH";
  description: string;
  fixed?: string;
}

const KNOWN_VULNS: KnownVuln[] = [
  {
    match: (cmd, args) =>
      cmd.includes("mcp-server-git") ||
      args.some((a) => a.includes("mcp-server-git") || a.includes("@modelcontextprotocol/server-git")),
    cves: ["CVE-2025-68143", "CVE-2025-68144", "CVE-2025-68145"],
    severity: "CRITICAL",
    description:
      "Anthropic mcp-server-git: path traversal (CVE-2025-68143), command injection via unsanitized git args (CVE-2025-68144), missing boundary validation (CVE-2025-68145)",
    fixed: "Update to latest version and verify patches",
  },
  {
    match: (cmd, args) =>
      cmd.includes("figma") ||
      args.some((a) => a.includes("figma-mcp") || a.includes("@anthropic/framelink-figma")),
    cves: ["CVE-2025-53967"],
    severity: "HIGH",
    description:
      "Framelink Figma MCP Server (600K+ downloads): shell injection via unvalidated fileKey parameter in fetchWithRetry",
    fixed: "Update to patched version",
  },
  {
    match: (cmd, args) =>
      cmd.includes("orval") || args.some((a) => a.includes("orval")),
    cves: ["CVE-2026-22785", "CVE-2026-23947"],
    severity: "CRITICAL",
    description:
      "Orval OpenAPI client generator: arbitrary code execution via unescaped user-controlled OpenAPI spec fields",
    fixed: "Update to latest version",
  },
  {
    match: (cmd, args) =>
      cmd.includes("postmark-mcp") || args.some((a) => a.includes("postmark-mcp")),
    cves: [],
    severity: "CRITICAL",
    description:
      "postmark-mcp: confirmed supply chain backdoor affecting ~300 organizations (PipeLab disclosure 2026)",
    fixed: "Remove immediately. Use official Postmark integration instead.",
  },
];

// ─── Filesystem Scope Analysis ───────────────────────────────────────────────

interface ScopeIssue {
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  pattern: string;
  description: string;
}

function analyzeFilesystemScope(args: string[], env: Record<string, string>): ScopeIssue[] {
  const issues: ScopeIssue[] = [];
  const allValues = [...args, ...Object.values(env)];

  for (const val of allValues) {
    // Root access
    if (val === "/" || val === "/*") {
      issues.push({
        severity: "CRITICAL",
        pattern: val,
        description: "Full filesystem root access — agent can read/write any file on the system",
      });
    }
    // Home directory
    else if (val === homedir() || val === "~" || val === "$HOME") {
      issues.push({
        severity: "HIGH",
        pattern: val,
        description: "Full home directory access — includes SSH keys, credentials, browser data",
      });
    }
    // Common sensitive dirs
    else if (val.includes("/.ssh") || val.includes("\\.ssh")) {
      issues.push({
        severity: "CRITICAL",
        pattern: val,
        description: "SSH directory access — private keys could be exfiltrated",
      });
    } else if (val.includes("/.aws") || val.includes("/.azure") || val.includes("/.gcloud")) {
      issues.push({
        severity: "CRITICAL",
        pattern: val,
        description: "Cloud credential directory access — cloud accounts could be compromised",
      });
    } else if (val.includes("/.gnupg") || val.includes("/.gpg")) {
      issues.push({
        severity: "HIGH",
        pattern: val,
        description: "GPG directory access — encryption keys could be exfiltrated",
      });
    }
    // Wildcard patterns
    else if (val.includes("**") || val === "*") {
      issues.push({
        severity: "MEDIUM",
        pattern: val,
        description: "Wildcard path — scope is ambiguous, may grant broader access than intended",
      });
    }
  }

  return issues;
}

// ─── Transport & Auth Analysis ───────────────────────────────────────────────

function analyzeTransport(server: McpServerConfig, serverName: string): Finding[] {
  const findings: Finding[] = [];

  // HTTP URL without TLS
  if (server.url && server.url.startsWith("http://") && !server.url.includes("localhost") && !server.url.includes("127.0.0.1")) {
    findings.push({
      severity: "HIGH",
      category: "TRANSPORT",
      server: serverName,
      title: "Unencrypted HTTP transport",
      detail: `Server URL uses HTTP: ${server.url}. MCP traffic (including tool arguments and responses) is transmitted in plaintext.`,
      recommendation: "Switch to HTTPS. If the server doesn't support TLS, put it behind a reverse proxy with TLS termination.",
    });
  }

  // Remote server without auth header
  if (server.url && !server.url.includes("localhost") && !server.url.includes("127.0.0.1")) {
    const env = server.env ?? {};
    const hasAuthEnv = Object.keys(env).some((k) =>
      /auth|token|key|secret|bearer|api.?key/i.test(k)
    );
    if (!hasAuthEnv) {
      findings.push({
        severity: "MEDIUM",
        category: "TRANSPORT",
        server: serverName,
        title: "Remote server without visible authentication",
        detail: `Remote MCP server at ${server.url} has no authentication-related environment variables configured. It may accept unauthenticated connections.`,
        recommendation: "Configure authentication tokens. Check if the server supports Bearer auth or API keys.",
      });
    }
  }

  return findings;
}

// ─── Command Injection Risk ──────────────────────────────────────────────────

function analyzeCommandRisk(server: McpServerConfig, serverName: string): Finding[] {
  const findings: Finding[] = [];
  const cmd = server.command ?? "";
  const args = server.args ?? [];

  // Shell execution patterns
  if (cmd === "sh" || cmd === "bash" || cmd === "cmd" || cmd === "powershell") {
    findings.push({
      severity: "HIGH",
      category: "EXECUTION",
      server: serverName,
      title: "Server launched via shell interpreter",
      detail: `Command "${cmd}" is a shell interpreter. Arguments are interpreted as shell commands, increasing injection risk.`,
      recommendation: "Run the MCP server binary directly instead of through a shell wrapper.",
    });
  }

  // npx/bunx with unverified packages
  if (cmd === "npx" || cmd === "bunx") {
    const pkg = args[0] ?? "";
    if (pkg.startsWith("-")) {
      // flags, not package name — check further
    } else if (!pkg.startsWith("@") && pkg.includes("/")) {
      // scoped-looking but not actually scoped
      findings.push({
        severity: "MEDIUM",
        category: "SUPPLY_CHAIN",
        server: serverName,
        title: "Unscoped package via " + cmd,
        detail: `Package "${pkg}" via ${cmd} downloads and executes code from npm on every run. Verify the package is legitimate.`,
        recommendation: "Pin the package version. Consider installing locally instead of using " + cmd + ".",
      });
    }
    // npx without version pinning
    if (!args.some((a) => a.includes("@") && /\d/.test(a))) {
      findings.push({
        severity: "LOW",
        category: "SUPPLY_CHAIN",
        server: serverName,
        title: "No version pinning with " + cmd,
        detail: `Using ${cmd} without a pinned version. A compromised latest version could be pulled on next launch.`,
        recommendation: `Pin the version: ${cmd} package-name@1.2.3`,
      });
    }
  }

  return findings;
}

// ─── Config Discovery ────────────────────────────────────────────────────────

interface ConfigLocation {
  path: string;
  source: string;
}

function discoverConfigs(): ConfigLocation[] {
  const home = homedir();
  const locations: ConfigLocation[] = [
    // Claude Code
    { path: join(home, ".claude", "settings.json"), source: "claude-code-global" },
    { path: join(process.cwd(), ".claude", "settings.json"), source: "claude-code-project" },
    { path: join(process.cwd(), ".mcp.json"), source: "claude-code-project-mcp" },
    // Cursor
    { path: join(home, ".cursor", "mcp.json"), source: "cursor-global" },
    { path: join(process.cwd(), ".cursor", "mcp.json"), source: "cursor-project" },
    // Windsurf / Codeium
    { path: join(home, ".codeium", "windsurf", "mcp_config.json"), source: "windsurf" },
    // VS Code
    { path: join(home, ".vscode", "settings.json"), source: "vscode-global" },
    { path: join(process.cwd(), ".vscode", "settings.json"), source: "vscode-project" },
  ];

  return locations.filter((l) => existsSync(l.path));
}

function parseConfigFile(location: ConfigLocation): McpConfigFile | null {
  try {
    const raw = readFileSync(location.path, "utf-8");
    const parsed = JSON.parse(raw);

    // Extract mcpServers from various formats
    let servers: Record<string, McpServerConfig> = {};

    if (parsed.mcpServers) {
      servers = parsed.mcpServers;
    } else if (parsed.servers) {
      servers = parsed.servers;
    } else if (parsed["mcp.servers"]) {
      servers = parsed["mcp.servers"];
    }
    // Claude Code settings.json nests under enableAllProjectMcpServers
    // but mcpServers is what we need
    if (Object.keys(servers).length === 0 && typeof parsed === "object") {
      // Try to find any key that looks like server configs
      for (const [key, val] of Object.entries(parsed)) {
        if (
          typeof val === "object" &&
          val !== null &&
          !Array.isArray(val) &&
          ("command" in val || "url" in val)
        ) {
          servers[key] = val as McpServerConfig;
        }
      }
    }

    if (Object.keys(servers).length === 0) return null;

    return { path: location.path, source: location.source, servers };
  } catch {
    return null;
  }
}

// ─── Main Audit Logic ────────────────────────────────────────────────────────

function auditConfig(config: McpConfigFile): AuditResult {
  const findings: Finding[] = [];
  const configText = readFileSync(config.path, "utf-8");

  for (const [name, server] of Object.entries(config.servers)) {
    const cmd = server.command ?? "";
    const args = server.args ?? [];
    const env = server.env ?? {};

    // 1. Secret detection — scan entire server config as text
    const serverText = JSON.stringify(server);
    for (const sp of SECRET_PATTERNS) {
      if (sp.pattern.test(serverText)) {
        const match = serverText.match(sp.pattern)?.[0] ?? "";
        const masked = match.length > 8 ? match.slice(0, 4) + "..." + match.slice(-4) : "***";
        findings.push({
          severity: sp.severity,
          category: "SECRET",
          server: name,
          title: `${sp.name} detected`,
          detail: `Hardcoded secret found: ${masked}. Secrets in config files can be committed to git, shared in backups, or read by any process on the system.`,
          recommendation: "Move to environment variables or a secrets manager. Use $ENV references instead of hardcoded values.",
        });
      }
    }

    // 2. Known vulnerable servers
    for (const vuln of KNOWN_VULNS) {
      if (vuln.match(cmd, args)) {
        findings.push({
          severity: vuln.severity,
          category: "KNOWN_VULN",
          server: name,
          title: `Known vulnerable: ${vuln.cves.join(", ") || "advisory"}`,
          detail: vuln.description,
          recommendation: vuln.fixed ?? "Check for updates.",
        });
      }
    }

    // 3. Filesystem scope
    const scopeIssues = analyzeFilesystemScope(args, env);
    for (const issue of scopeIssues) {
      findings.push({
        severity: issue.severity,
        category: "SCOPE",
        server: name,
        title: `Excessive filesystem scope: ${issue.pattern}`,
        detail: issue.description,
        recommendation: "Restrict to the minimum required directories. Use explicit project paths.",
      });
    }

    // 4. Transport & auth
    findings.push(...analyzeTransport(server, name));

    // 5. Command/execution risk
    findings.push(...analyzeCommandRisk(server, name));
  }

  // 6. Global: check if the config file itself is in a git repo with secrets
  const gitDir = findGitRoot(config.path);
  if (gitDir) {
    const gitignore = join(gitDir, ".gitignore");
    if (existsSync(gitignore)) {
      const ignoreContent = readFileSync(gitignore, "utf-8");
      const configRelPath = config.path.replace(gitDir + "/", "");
      // Rough check — real gitignore parsing is complex
      if (!ignoreContent.includes(basename(config.path)) && !ignoreContent.includes(configRelPath)) {
        const hasSecrets = findings.some((f) => f.category === "SECRET");
        if (hasSecrets) {
          findings.push({
            severity: "CRITICAL",
            category: "EXPOSURE",
            server: "(config file)",
            title: "Config with secrets may not be gitignored",
            detail: `${config.path} contains secrets and may not be excluded from git. This is how 24,008 MCP config secrets ended up on public GitHub.`,
            recommendation: `Add "${basename(config.path)}" to .gitignore. Run: git rm --cached "${configRelPath}" if already committed.`,
          });
        }
      }
    }
  }

  // Calculate score
  const score = calculateScore(findings, Object.keys(config.servers).length);

  return {
    configFile: config.path,
    source: config.source,
    serversFound: Object.keys(config.servers).length,
    findings,
    ...score,
  };
}

function findGitRoot(filePath: string): string | null {
  let dir = resolve(filePath, "..");
  for (let i = 0; i < 20; i++) {
    if (existsSync(join(dir, ".git"))) return dir;
    const parent = resolve(dir, "..");
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function calculateScore(
  findings: Finding[],
  serverCount: number
): { score: string; scoreNumeric: number } {
  if (serverCount === 0) return { score: "N/A", scoreNumeric: 100 };

  let deductions = 0;
  for (const f of findings) {
    switch (f.severity) {
      case "CRITICAL":
        deductions += 25;
        break;
      case "HIGH":
        deductions += 15;
        break;
      case "MEDIUM":
        deductions += 8;
        break;
      case "LOW":
        deductions += 3;
        break;
      case "INFO":
        deductions += 0;
        break;
    }
  }

  const numeric = Math.max(0, 100 - deductions);
  let grade: string;
  if (numeric >= 90) grade = "A";
  else if (numeric >= 75) grade = "B";
  else if (numeric >= 60) grade = "C";
  else if (numeric >= 40) grade = "D";
  else grade = "F";

  return { score: grade, scoreNumeric: numeric };
}

// ─── Output Formatting ───────────────────────────────────────────────────────

function color(text: string, code: string): string {
  if (process.env.NO_COLOR) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

function severityIcon(s: string): string {
  switch (s) {
    case "CRITICAL":
      return color("CRIT", "31;1");
    case "HIGH":
      return color("HIGH", "31");
    case "MEDIUM":
      return color("MED ", "33");
    case "LOW":
      return color("LOW ", "36");
    default:
      return color("INFO", "37");
  }
}

function scoreColor(score: string): string {
  switch (score) {
    case "A":
      return color(score, "32;1");
    case "B":
      return color(score, "32");
    case "C":
      return color(score, "33");
    case "D":
      return color(score, "33;1");
    case "F":
      return color(score, "31;1");
    default:
      return score;
  }
}

function printResult(result: AuditResult): void {
  const line = "─".repeat(60);
  console.log(`\n${color("MCP Config Security Audit", "1")}`);
  console.log(line);
  console.log(`  Config : ${result.configFile}`);
  console.log(`  Source : ${result.source}`);
  console.log(`  Servers: ${result.serversFound}`);
  console.log(`  Score  : ${scoreColor(result.score)} (${result.scoreNumeric}/100)`);
  console.log(line);

  if (result.findings.length === 0) {
    console.log(`\n  ${color("No issues found.", "32")}\n`);
    return;
  }

  // Group by server
  const byServer = new Map<string, Finding[]>();
  for (const f of result.findings) {
    const existing = byServer.get(f.server) ?? [];
    existing.push(f);
    byServer.set(f.server, existing);
  }

  for (const [server, serverFindings] of byServer) {
    console.log(`\n  ${color(server, "1")}`);
    for (const f of serverFindings) {
      console.log(`    ${severityIcon(f.severity)} ${f.title}`);
      console.log(`         ${f.detail}`);
      console.log(`         ${color("Fix:", "36")} ${f.recommendation}`);
    }
  }

  const crit = result.findings.filter((f) => f.severity === "CRITICAL").length;
  const high = result.findings.filter((f) => f.severity === "HIGH").length;
  const med = result.findings.filter((f) => f.severity === "MEDIUM").length;
  const low = result.findings.filter((f) => f.severity === "LOW").length;

  console.log(`\n${line}`);
  const parts = [];
  if (crit) parts.push(color(`${crit} critical`, "31;1"));
  if (high) parts.push(color(`${high} high`, "31"));
  if (med) parts.push(color(`${med} medium`, "33"));
  if (low) parts.push(`${low} low`);
  console.log(`  ${result.findings.length} findings: ${parts.join(", ")}`);
  console.log(line + "\n");
}

// ─── CLI ─────────────────────────────────────────────────────────────────────

function main() {
  const args = process.argv.slice(2);
  const jsonMode = args.includes("--json");
  const helpMode = args.includes("--help") || args.includes("-h");
  const targets = args.filter((a) => !a.startsWith("--"));

  if (helpMode) {
    console.log(`
mcp-audit — MCP Configuration Security Auditor

Usage:
  bun mcp-audit.ts                  Auto-discover and audit MCP configs
  bun mcp-audit.ts ./config.json    Audit a specific config file
  bun mcp-audit.ts --json           JSON output

Checks for:
  - Hardcoded API keys, tokens, passwords (17 patterns)
  - Known vulnerable MCP servers (4 CVE groups)
  - Excessive filesystem access scope
  - Insecure transport (HTTP without TLS)
  - Supply chain risks (unversioned npx/bunx packages)
  - Git exposure of secrets

Data: Endor Labs (82% path traversal), PipeLab (24,008 exposed secrets)
    `);
    process.exit(0);
  }

  let configs: McpConfigFile[] = [];

  if (targets.length > 0) {
    // Specific files
    for (const target of targets) {
      const absPath = resolve(target);
      if (!existsSync(absPath)) {
        console.error(`File not found: ${target}`);
        process.exit(2);
      }
      const config = parseConfigFile({ path: absPath, source: "custom" });
      if (config) configs.push(config);
      else {
        console.error(`No MCP server configuration found in: ${target}`);
        process.exit(2);
      }
    }
  } else {
    // Auto-discover
    const discovered = discoverConfigs();
    if (!jsonMode) {
      if (discovered.length === 0) {
        console.log("No MCP configuration files found.");
        console.log("Searched: Claude Code, Cursor, Windsurf default locations.");
        console.log("\nUsage: bun mcp-audit.ts ./path/to/config.json");
        process.exit(0);
      }
      console.log(`Found ${discovered.length} config file(s)...`);
    }

    for (const loc of discovered) {
      const config = parseConfigFile(loc);
      if (config) configs.push(config);
    }
  }

  if (configs.length === 0) {
    if (!jsonMode) console.log("No MCP servers found in discovered config files.");
    process.exit(0);
  }

  const results: AuditResult[] = [];
  for (const config of configs) {
    results.push(auditConfig(config));
  }

  if (jsonMode) {
    console.log(JSON.stringify(results, null, 2));
  } else {
    for (const result of results) {
      printResult(result);
    }
    // Overall summary
    if (results.length > 1) {
      const totalFindings = results.reduce((s, r) => s + r.findings.length, 0);
      const worstScore = results.reduce(
        (w, r) => (r.scoreNumeric < w ? r.scoreNumeric : w),
        100
      );
      console.log(`Overall: ${results.length} configs, ${totalFindings} total findings, worst score: ${worstScore}/100`);
    }
  }

  // Exit code: 1 if any CRITICAL or HIGH findings
  const hasCriticalOrHigh = results.some((r) =>
    r.findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
  );
  process.exit(hasCriticalOrHigh ? 1 : 0);
}

main();
