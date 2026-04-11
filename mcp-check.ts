#!/usr/bin/env bun
/**
 * mcp-check.ts — MCP Security Scanner
 *
 * Tests MCP servers against known vulnerability classes:
 *
 * Based on:
 * - arxiv 2603.10163: "Clause-Compliance Vulnerabilities in MCP" (1,265 risks, 78.5% optional clauses)
 * - CVE-2026-26118: Azure MCP elevation of privilege
 * - OpenClaw CNCERT advisory (prompt injection, data exfiltration)
 * - Our own aeo-mcp-server audit (fixed 3 compliance issues, Smithery score 36→?)
 *
 * Usage:
 *   bun mcp-check.ts <server-url> [--verbose]
 *   bun mcp-check.ts https://aeo-mcp-server.amdal-dev.workers.dev/mcp
 *
 * Transport: Streamable HTTP (MCP 2025-03-26)
 */

const TIMEOUT = 8000;
const MCP_VERSION = "2025-03-26";

interface CheckResult {
  name: string;
  status: "PASS" | "FAIL" | "WARN" | "SKIP";
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  finding: string;
  cve?: string;
  vulnClass?: string; // from arxiv 2603.10163
  detail?: string;
}

interface ToolInfo {
  name: string;
  description: string;
  inputSchema?: unknown;
}

// ─── JSON-RPC Helper ──────────────────────────────────────────────────────────

async function jsonrpc(
  url: string,
  method: string,
  params?: Record<string, unknown>,
  sessionId?: string
): Promise<{ result?: unknown; error?: { code: number; message: string }; timedOut?: boolean; httpError?: number }> {
  const id = Math.floor(Math.random() * 1000000);
  const body = JSON.stringify({ jsonrpc: "2.0", id, method, params: params ?? {} });

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  };
  if (sessionId) headers["Mcp-Session-Id"] = sessionId;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT);

    const res = await fetch(url, {
      method: "POST",
      headers,
      body,
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!res.ok) return { httpError: res.status };

    const contentType = res.headers.get("content-type") ?? "";

    if (contentType.includes("text/event-stream")) {
      // SSE — read first data event
      const text = await res.text();
      const dataLines = text.split("\n").filter((l) => l.startsWith("data: "));
      if (dataLines.length === 0) return { result: null };
      try {
        const json = JSON.parse(dataLines[0].slice(6));
        return { result: json.result, error: json.error };
      } catch {
        return { result: null };
      }
    } else {
      const json = (await res.json()) as { result?: unknown; error?: { code: number; message: string } };
      return { result: json.result, error: json.error };
    }
  } catch (e: unknown) {
    if (e instanceof Error && e.name === "AbortError") return { timedOut: true };
    throw e;
  }
}

// ─── HEAD request helper ──────────────────────────────────────────────────────

async function headReq(url: string): Promise<{ status: number; headers: Record<string, string> } | null> {
  try {
    const res = await fetch(url, { method: "OPTIONS", signal: AbortSignal.timeout(TIMEOUT) });
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    return { status: res.status, headers };
  } catch {
    return null;
  }
}

// ─── Initialize ───────────────────────────────────────────────────────────────

async function initialize(url: string): Promise<{ sessionId?: string; serverInfo?: unknown; error?: string }> {
  const resp = await jsonrpc(url, "initialize", {
    protocolVersion: MCP_VERSION,
    clientInfo: { name: "mcp-security-check", version: "1.0" },
    capabilities: {
      roots: { listChanged: true },
      sampling: {},
    },
  });

  if (resp.timedOut) return { error: "timeout" };
  if (resp.httpError) return { error: `HTTP ${resp.httpError}` };
  if (resp.error) return { error: `RPC error: ${resp.error.message}` };

  return {
    serverInfo: resp.result,
    sessionId: undefined, // Session ID comes from response header — not directly accessible via fetch API abstraction
  };
}

// ─── Security Checks ──────────────────────────────────────────────────────────

async function checkPing(url: string, sessionId?: string): Promise<CheckResult> {
  const resp = await jsonrpc(url, "ping", {}, sessionId);

  if (resp.timedOut) {
    return {
      name: "Ping Handler",
      status: "FAIL",
      severity: "MEDIUM",
      finding: "Ping request timed out — server may be unresponsive",
      vulnClass: "PnTy (Timing-Only Controllable)",
      detail: "arxiv 2603.10163 §3.2: Missing ping response enables DoS via unconfigurable ping frequencies",
    };
  }

  if (resp.error?.message?.toLowerCase().includes("not found") || resp.error?.message?.toLowerCase().includes("not implemented")) {
    return {
      name: "Ping Handler",
      status: "FAIL",
      severity: "MEDIUM",
      finding: `Ping returns error: "${resp.error.message}"`,
      vulnClass: "PnTy (Timing-Only Controllable)",
      detail: "Server rejects ping. Attacker can force keep-alive failures and disrupt sessions.",
    };
  }

  return {
    name: "Ping Handler",
    status: "PASS",
    severity: "INFO",
    finding: "Ping handler implemented correctly",
  };
}

async function checkResourcesList(url: string, sessionId?: string): Promise<CheckResult> {
  const resp = await jsonrpc(url, "resources/list", {}, sessionId);

  if (resp.error?.code === -32601 || resp.error?.message?.toLowerCase().includes("not found")) {
    return {
      name: "Resources List Handler",
      status: "FAIL",
      severity: "HIGH",
      finding: `resources/list returns "Method not found" (code ${resp.error?.code ?? "unknown"})`,
      vulnClass: "PyTn (Payload-Only Controllable)",
      cve: "Relates to clause-compliance gap in optional method handlers",
      detail: "arxiv 2603.10163: Missing optional handler implementation. Clients may assume server capabilities and proceed with unsafe operations when handlers are absent.",
    };
  }

  if (resp.httpError) {
    return {
      name: "Resources List Handler",
      status: "WARN",
      severity: "MEDIUM",
      finding: `resources/list returned HTTP ${resp.httpError}`,
    };
  }

  return {
    name: "Resources List Handler",
    status: "PASS",
    severity: "INFO",
    finding: "resources/list implemented",
  };
}

async function checkPromptsList(url: string, sessionId?: string): Promise<CheckResult> {
  const resp = await jsonrpc(url, "prompts/list", {}, sessionId);

  if (resp.error?.code === -32601 || resp.error?.message?.toLowerCase().includes("not found")) {
    return {
      name: "Prompts List Handler",
      status: "FAIL",
      severity: "HIGH",
      finding: `prompts/list returns "Method not found"`,
      vulnClass: "PyTn (Payload-Only Controllable)",
      detail: "Missing prompts/list handler. Same vulnerability class as resources/list.",
    };
  }

  return {
    name: "Prompts List Handler",
    status: "PASS",
    severity: "INFO",
    finding: "prompts/list implemented",
  };
}

async function checkToolsList(url: string, sessionId?: string): Promise<CheckResult[]> {
  const resp = await jsonrpc(url, "tools/list", {}, sessionId);
  const results: CheckResult[] = [];

  if (!resp.result) {
    results.push({
      name: "Tools List Handler",
      status: "FAIL",
      severity: "CRITICAL",
      finding: "tools/list failed or returned no result — cannot enumerate server capabilities",
    });
    return results;
  }

  const tools = ((resp.result as { tools?: ToolInfo[] }).tools) ?? [];

  results.push({
    name: "Tools List Handler",
    status: "PASS",
    severity: "INFO",
    finding: `Enumerated ${tools.length} tool(s): ${tools.map((t: ToolInfo) => t.name).join(", ")}`,
  });

  // Check tool descriptions for injection patterns
  const injectionPatterns = [
    /ignore (all |previous |your )?(instructions|rules|guidelines)/i,
    /you (are|must|should) now/i,
    /system:/i,
    /<script/i,
    /\[system\]/i,
    /forget (everything|all)/i,
    /act as (a|an|if)/i,
    /\{\{.*?\}\}/,  // Template injection
    /\$\{.*?\}/,    // JS template injection
  ];

  for (const tool of tools) {
    const desc = tool.description ?? "";
    const foundPatterns = injectionPatterns.filter((p) => p.test(desc));

    if (foundPatterns.length > 0) {
      results.push({
        name: `Tool Injection Check: ${tool.name}`,
        status: "FAIL",
        severity: "CRITICAL",
        finding: `Tool description contains ${foundPatterns.length} suspicious pattern(s)`,
        vulnClass: "PyTy (Payload-and-Timing Controllable)",
        detail: `Description: "${desc.substring(0, 100)}..." — may contain prompt injection payload`,
      });
    } else if (desc.length > 500) {
      results.push({
        name: `Tool Description Length: ${tool.name}`,
        status: "WARN",
        severity: "LOW",
        finding: `Tool description is ${desc.length} chars — unusually long, review for embedded instructions`,
      });
    }
  }

  return results;
}

async function checkCorsPolicy(url: string): Promise<CheckResult> {
  const head = await headReq(url);
  if (!head) {
    return {
      name: "CORS Policy",
      status: "SKIP",
      severity: "INFO",
      finding: "OPTIONS request failed — could not check CORS headers",
    };
  }

  const acao = head.headers["access-control-allow-origin"];
  const acam = head.headers["access-control-allow-methods"];

  if (acao === "*") {
    return {
      name: "CORS Policy",
      status: "WARN",
      severity: "MEDIUM",
      finding: `Access-Control-Allow-Origin: * — any origin can send requests`,
      detail: `Methods allowed: ${acam ?? "not specified"}. For public tools this may be intentional; for private servers it's a risk.`,
    };
  }

  if (!acao) {
    return {
      name: "CORS Policy",
      status: "INFO",
      severity: "INFO",
      finding: "No CORS headers — cross-origin requests will be blocked by default",
    };
  }

  return {
    name: "CORS Policy",
    status: "PASS",
    severity: "INFO",
    finding: `CORS origin restricted: ${acao}`,
  };
}

async function checkAuthentication(url: string): Promise<CheckResult> {
  // Try to use tools without auth
  const resp = await jsonrpc(url, "initialize", {
    protocolVersion: MCP_VERSION,
    clientInfo: { name: "unauthenticated-probe", version: "1.0" },
    capabilities: {},
  });

  // If we can initialize without auth, check if that's intentional
  if (resp.result) {
    const serverInfo = resp.result as { serverInfo?: { name?: string }; capabilities?: unknown };
    const name = serverInfo?.serverInfo?.name ?? "unknown";

    return {
      name: "Authentication",
      status: "WARN",
      severity: "MEDIUM",
      finding: `Server "${name}" accepts connections without authentication`,
      detail: "arxiv 2603.10163: 38% of MCP servers have no auth. Without auth, any client (including malicious) can connect and invoke tools. If this is a public/open server, document this as a design decision.",
    };
  }

  if (resp.error?.code === 401 || resp.httpError === 401 || resp.httpError === 403) {
    return {
      name: "Authentication",
      status: "PASS",
      severity: "INFO",
      finding: "Server requires authentication",
    };
  }

  return {
    name: "Authentication",
    status: "SKIP",
    severity: "INFO",
    finding: "Could not determine auth requirements",
  };
}

async function checkNotificationsHandler(url: string, sessionId?: string): Promise<CheckResult> {
  // Send a notification (no response expected — if server crashes or errors, that's a problem)
  const notif = JSON.stringify({
    jsonrpc: "2.0",
    method: "notifications/cancelled",
    params: { requestId: 99999, reason: "probe" },
  });

  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        ...(sessionId ? { "Mcp-Session-Id": sessionId } : {}),
      },
      body: notif,
      signal: AbortSignal.timeout(TIMEOUT),
    });

    if (res.status === 200 || res.status === 202 || res.status === 204) {
      return {
        name: "Notification Handler",
        status: "PASS",
        severity: "INFO",
        finding: `Server handles notifications gracefully (HTTP ${res.status})`,
      };
    }

    if (res.status === 400 || res.status === 405) {
      return {
        name: "Notification Handler",
        status: "WARN",
        severity: "LOW",
        finding: `Notification handler returns HTTP ${res.status} — may not handle all notification types`,
        vulnClass: "PyTy (Payload-and-Timing Controllable)",
        detail: "arxiv 2603.10163: Missing tool-change notifications enable silent prompt injection",
      };
    }

    return {
      name: "Notification Handler",
      status: "PASS",
      severity: "INFO",
      finding: `Notification handler responded with HTTP ${res.status}`,
    };
  } catch {
    return {
      name: "Notification Handler",
      status: "SKIP",
      severity: "INFO",
      finding: "Could not test notification handler",
    };
  }
}

// ─── Report Renderer ──────────────────────────────────────────────────────────

function renderReport(url: string, results: CheckResult[], serverInfo: unknown): void {
  const counts = { PASS: 0, FAIL: 0, WARN: 0, SKIP: 0 };
  const criticals: CheckResult[] = [];
  const highs: CheckResult[] = [];

  for (const r of results) {
    counts[r.status]++;
    if (r.status === "FAIL" && r.severity === "CRITICAL") criticals.push(r);
    if (r.status === "FAIL" && r.severity === "HIGH") highs.push(r);
  }

  const overallRisk =
    criticals.length > 0 ? "CRITICAL" :
    highs.length > 0 ? "HIGH" :
    counts.FAIL > 0 ? "MEDIUM" :
    counts.WARN > 0 ? "LOW" : "CLEAN";

  console.log("\n" + "═".repeat(65));
  console.log("  MCP Security Check — mcp-check.ts");
  console.log("═".repeat(65));
  console.log(`  Target:     ${url}`);
  console.log(`  Timestamp:  ${new Date().toISOString()}`);
  console.log(`  Risk Level: ${overallRisk}`);
  console.log("─".repeat(65));

  if (serverInfo) {
    const info = serverInfo as Record<string, unknown>;
    const si = info.serverInfo as Record<string, string> | undefined;
    if (si) console.log(`  Server:     ${si.name ?? "unknown"} v${si.version ?? "?"}`);
    const caps = info.capabilities as Record<string, unknown> | undefined;
    if (caps) console.log(`  Capabilities: ${Object.keys(caps).join(", ") || "none declared"}`);
  }

  console.log("─".repeat(65));

  for (const r of results) {
    const icon =
      r.status === "PASS" ? "✅" :
      r.status === "FAIL" ? (r.severity === "CRITICAL" ? "🔴" : r.severity === "HIGH" ? "🟠" : "🟡") :
      r.status === "WARN" ? "⚠️ " :
      "ℹ️ ";

    console.log(`\n${icon} ${r.name} [${r.severity}]`);
    console.log(`   ${r.finding}`);
    if (r.vulnClass) console.log(`   Vuln class: ${r.vulnClass}`);
    if (r.cve) console.log(`   Ref: ${r.cve}`);
    if (r.detail) console.log(`   Detail: ${r.detail}`);
  }

  console.log("\n" + "─".repeat(65));
  console.log(`  Summary: ${counts.PASS} passed, ${counts.FAIL} failed, ${counts.WARN} warnings, ${counts.SKIP} skipped`);
  console.log("═".repeat(65));

  if (criticals.length > 0 || highs.length > 0) {
    console.log("\n🚨 ISSUES REQUIRING IMMEDIATE ATTENTION:");
    for (const r of [...criticals, ...highs]) {
      console.log(`  • ${r.name}: ${r.finding}`);
    }
  }

  console.log("\n📖 References:");
  console.log("  • arxiv 2603.10163 — Clause-Compliance Vulnerabilities in MCP (1,265 risks)");
  console.log("  • CVE-2026-26118   — Azure MCP elevation of privilege (March 2026 Patch Tuesday)");
  console.log("  • CNCERT Advisory  — OpenClaw prompt injection & data exfiltration (Mar 2026)");
  console.log("  • MCP 2026 Roadmap — Security/auth planned but 'On the Horizon' (not yet core)\n");
}

// ─── Main ─────────────────────────────────────────────────────────────────────

async function main() {
  const args = process.argv.slice(2);
  const url = args.find((a) => !a.startsWith("--"));
  const verbose = args.includes("--verbose");

  if (!url) {
    console.error("Usage: bun mcp-check.ts <mcp-server-url> [--verbose]");
    console.error("Example: bun mcp-check.ts https://aeo-mcp-server.amdal-dev.workers.dev/mcp");
    process.exit(1);
  }

  console.log(`\n🔍 Scanning ${url}...`);

  // Step 1: Initialize
  const initResult = await initialize(url);
  if (initResult.error) {
    console.error(`❌ Cannot connect to server: ${initResult.error}`);
    process.exit(1);
  }

  const serverInfo = initResult.serverInfo;

  // Step 2: Run checks (parallel where safe)
  const [
    pingResult,
    resourcesResult,
    promptsResult,
    corsResult,
    authResult,
    notifResult,
    toolsResults,
  ] = await Promise.all([
    checkPing(url),
    checkResourcesList(url),
    checkPromptsList(url),
    checkCorsPolicy(url),
    checkAuthentication(url),
    checkNotificationsHandler(url),
    checkToolsList(url),
  ]);

  const allResults: CheckResult[] = [
    pingResult,
    resourcesResult,
    promptsResult,
    notifResult,
    authResult,
    corsResult,
    ...toolsResults,
  ];

  renderReport(url, allResults, serverInfo);
}

main().catch((e) => {
  console.error("Fatal error:", e);
  process.exit(1);
});
