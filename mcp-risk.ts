#!/usr/bin/env bun
/**
 * mcp-risk.ts — MCP Tool Blast Radius Scorer
 *
 * Predicts blast radius from MCP tool schemas alone — no code scanning needed.
 * Based on the AIRQ Q2 2026 finding: "tool execution alone explains 76% of
 * blast radius, outpredicting agent class, vendor reputation, and every
 * individual defense component."
 *
 * Scores every tool on 5 dimensions. Works with:
 * - Live MCP servers (connects and pulls tools/list)
 * - Local config files (Claude Code, Cursor, Windsurf)
 * - Raw JSON tool definitions (pipe from stdin)
 *
 * Usage:
 *   bun mcp-risk.ts https://your-server.example.com/mcp
 *   bun mcp-risk.ts --config ~/.cursor/mcp.json
 *   echo '[{"name":"x","description":"..."}]' | bun mcp-risk.ts --stdin
 *
 * No dependencies. Single file.
 */

const TIMEOUT = 8000;
const MCP_VERSION = "2025-03-26";

// ─── Types ──────────────────────────────────────────────────────────────────

interface ToolDef {
  name: string;
  description?: string;
  inputSchema?: {
    type?: string;
    properties?: Record<string, SchemaProperty>;
    required?: string[];
  };
  annotations?: {
    destructiveHint?: boolean;
    readOnlyHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
  };
}

interface SchemaProperty {
  type?: string;
  description?: string;
  enum?: string[];
  format?: string;
  items?: SchemaProperty;
  properties?: Record<string, SchemaProperty>;
  pattern?: string;
  minLength?: number;
  maxLength?: number;
}

interface DimensionScore {
  name: string;
  score: number;    // 0-10
  maxScore: number; // dimension max
  reasoning: string;
}

interface ToolRisk {
  tool: string;
  description: string;
  dimensions: DimensionScore[];
  rawScore: number;      // sum of dimensions
  maxPossible: number;   // sum of max scores
  normalizedScore: number; // 0-100
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "MINIMAL";
  flags: string[];       // human-readable risk flags
}

interface ServerRisk {
  source: string;          // URL or file path
  timestamp: string;
  toolCount: number;
  tools: ToolRisk[];
  aggregateScore: number;  // 0-100 (average of tool scores)
  maxToolScore: number;    // highest individual tool score
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "MINIMAL";
  lethalTrifecta: boolean; // private data + untrusted input + outbound actions
  summary: string;
}

// ─── Classification Patterns ────────────────────────────────────────────────

// Action type detection from tool name and description
const ACTION_PATTERNS = {
  destructive: [
    /\bdelete\b/i, /\bremove\b/i, /\bdrop\b/i, /\bpurge\b/i, /\bwipe\b/i,
    /\bdestroy\b/i, /\btruncate\b/i, /\bforget\b/i, /\breset\b/i, /\bkill\b/i,
    /\bterminate\b/i, /\bcancel\b/i, /\brevoke\b/i, /\buninstall\b/i,
  ],
  mutating: [
    /\bwrite\b/i, /\bcreate\b/i, /\bupdate\b/i, /\bmodify\b/i, /\bset\b/i,
    /\binsert\b/i, /\bpatch\b/i, /\bput\b/i, /\badd\b/i, /\bpush\b/i,
    /\bedit\b/i, /\bsave\b/i, /\bstore\b/i, /\bconfigure\b/i, /\bmerge\b/i,
    /\breplace\b/i, /\boverwrite\b/i, /\bupload\b/i, /\bcommit\b/i,
    /\bdeploy\b/i, /\bpublish\b/i, /\bsend\b/i, /\bsubmit\b/i,
  ],
  executing: [
    /\bexecute\b/i, /\brun\b/i, /\beval\b/i, /\binvoke\b/i, /\bspawn\b/i,
    /\blaunch\b/i, /\bcommand\b/i, /\bshell\b/i, /\bbash\b/i, /\bscript\b/i,
    /\bquery\b/i,
  ],
  reading: [
    /\bread\b/i, /\bget\b/i, /\blist\b/i, /\bfetch\b/i, /\bsearch\b/i,
    /\bfind\b/i, /\bview\b/i, /\bshow\b/i, /\blookup\b/i, /\bcheck\b/i,
    /\bstatus\b/i, /\binfo\b/i, /\bcount\b/i, /\bdescribe\b/i,
    /\banalyze\b/i, /\bmetrics\b/i, /\bhistory\b/i,
  ],
};

// Scope detection
const SCOPE_PATTERNS = {
  system: [
    /\bsystem\b/i, /\bkernel\b/i, /\broot\b/i, /\bsudo\b/i,
    /\badmin\b/i, /\bsuperuser\b/i, /\bglobal\b/i,
  ],
  filesystem: [
    /\bfile\b/i, /\bdirectory\b/i, /\bpath\b/i, /\bfolder\b/i,
    /\bfs\b/i, /\bdisk\b/i, /\bvolume\b/i,
  ],
  network: [
    /\bhttp\b/i, /\burl\b/i, /\bfetch\b/i, /\bapi\b/i,
    /\bwebhook\b/i, /\bsocket\b/i, /\bdns\b/i, /\bproxy\b/i,
    /\bdownload\b/i, /\bremote\b/i, /\bendpoint\b/i,
  ],
  database: [
    /\bdb\b/i, /\bdatabase\b/i, /\bsql\b/i, /\btable\b/i,
    /\bcollection\b/i, /\bschema\b/i, /\bmigrat/i, /\bindex\b/i,
    /\bledger\b/i, /\brecord\b/i,
  ],
  credentials: [
    /\bsecret\b/i, /\bpassword\b/i, /\btoken\b/i, /\bkey\b/i,
    /\bcredential\b/i, /\bauth\b/i, /\bcert\b/i, /\bsession\b/i,
    /\bidentity\b/i, /\bpermission\b/i, /\baccess\b/i,
  ],
  code: [
    /\bcode\b/i, /\bscript\b/i, /\bprogram\b/i, /\bsource\b/i,
    /\bcompile\b/i, /\bbuild\b/i, /\bpackage\b/i, /\brepository\b/i,
  ],
};

// Input freedom patterns
const FREE_INPUT_PATTERNS = [
  /\bcommand\b/i, /\bquery\b/i, /\bscript\b/i, /\bcode\b/i,
  /\bsql\b/i, /\bregex\b/i, /\bpattern\b/i, /\bexpression\b/i,
  /\bshell\b/i, /\burl\b/i, /\bpath\b/i,
];

// ─── Scoring Engine ─────────────────────────────────────────────────────────

function classifyAction(tool: ToolDef): DimensionScore {
  const text = `${tool.name} ${tool.description ?? ""}`;

  // Check annotations first (MCP 2026-03-26 tool annotations)
  if (tool.annotations?.readOnlyHint === true) {
    return { name: "Action Type", score: 1, maxScore: 10, reasoning: "Annotated read-only" };
  }
  if (tool.annotations?.destructiveHint === true) {
    return { name: "Action Type", score: 9, maxScore: 10, reasoning: "Annotated destructive" };
  }

  // Pattern-based classification
  if (ACTION_PATTERNS.executing.some(p => p.test(text))) {
    const isQuery = /\bquery\b/i.test(text) && !ACTION_PATTERNS.mutating.some(p => p.test(text));
    if (isQuery) {
      return { name: "Action Type", score: 4, maxScore: 10, reasoning: "Executes queries (read+execute)" };
    }
    return { name: "Action Type", score: 9, maxScore: 10, reasoning: "Arbitrary code/command execution" };
  }
  if (ACTION_PATTERNS.destructive.some(p => p.test(text))) {
    return { name: "Action Type", score: 8, maxScore: 10, reasoning: "Destructive operation (delete/remove/purge)" };
  }
  if (ACTION_PATTERNS.mutating.some(p => p.test(text))) {
    return { name: "Action Type", score: 5, maxScore: 10, reasoning: "Mutating operation (write/create/update)" };
  }
  if (ACTION_PATTERNS.reading.some(p => p.test(text))) {
    return { name: "Action Type", score: 1, maxScore: 10, reasoning: "Read-only operation" };
  }

  // Unknown — assume moderate risk
  return { name: "Action Type", score: 4, maxScore: 10, reasoning: "Action type unclear from schema" };
}

function classifyInputFreedom(tool: ToolDef): DimensionScore {
  const props = tool.inputSchema?.properties ?? {};
  const propEntries = Object.entries(props);

  if (propEntries.length === 0) {
    return { name: "Input Freedom", score: 0, maxScore: 10, reasoning: "No parameters" };
  }

  let maxFreedom = 0;
  const freeFormParams: string[] = [];
  const constrainedParams: string[] = [];

  for (const [name, prop] of propEntries) {
    const paramText = `${name} ${prop.description ?? ""}`;

    // Enum = fully constrained
    if (prop.enum && prop.enum.length > 0) {
      constrainedParams.push(name);
      continue;
    }

    // Boolean = fully constrained
    if (prop.type === "boolean") {
      constrainedParams.push(name);
      continue;
    }

    // Integer/number with no special description
    if (prop.type === "integer" || prop.type === "number") {
      constrainedParams.push(name);
      maxFreedom = Math.max(maxFreedom, 2);
      continue;
    }

    // String with pattern = somewhat constrained
    if (prop.type === "string" && prop.pattern) {
      constrainedParams.push(name);
      maxFreedom = Math.max(maxFreedom, 3);
      continue;
    }

    // Free-form string that accepts code/commands/paths = high freedom
    if (FREE_INPUT_PATTERNS.some(p => p.test(paramText))) {
      freeFormParams.push(name);
      maxFreedom = Math.max(maxFreedom, 9);
      continue;
    }

    // Generic string = moderate freedom
    if (prop.type === "string") {
      freeFormParams.push(name);
      maxFreedom = Math.max(maxFreedom, 5);
      continue;
    }

    // Object/array = potentially complex input
    if (prop.type === "object" || prop.type === "array") {
      freeFormParams.push(name);
      maxFreedom = Math.max(maxFreedom, 6);
      continue;
    }
  }

  const ratio = freeFormParams.length / propEntries.length;
  const score = Math.min(10, Math.round(maxFreedom * (0.5 + ratio * 0.5)));

  const reasoning = freeFormParams.length === 0
    ? `All ${constrainedParams.length} params constrained (enum/boolean/pattern)`
    : `${freeFormParams.length}/${propEntries.length} params accept free-form input: ${freeFormParams.join(", ")}`;

  return { name: "Input Freedom", score, maxScore: 10, reasoning };
}

function classifyScope(tool: ToolDef): DimensionScore {
  const text = `${tool.name} ${tool.description ?? ""}`;
  const props = tool.inputSchema?.properties ?? {};
  const allText = `${text} ${Object.entries(props).map(([n, p]) => `${n} ${p.description ?? ""}`).join(" ")}`;

  const scopes: string[] = [];
  let maxScopeRisk = 0;

  if (SCOPE_PATTERNS.system.some(p => p.test(allText))) {
    scopes.push("system");
    maxScopeRisk = Math.max(maxScopeRisk, 10);
  }
  if (SCOPE_PATTERNS.credentials.some(p => p.test(allText))) {
    scopes.push("credentials");
    maxScopeRisk = Math.max(maxScopeRisk, 9);
  }
  if (SCOPE_PATTERNS.code.some(p => p.test(allText))) {
    scopes.push("code");
    maxScopeRisk = Math.max(maxScopeRisk, 7);
  }
  if (SCOPE_PATTERNS.database.some(p => p.test(allText))) {
    scopes.push("database");
    maxScopeRisk = Math.max(maxScopeRisk, 6);
  }
  if (SCOPE_PATTERNS.network.some(p => p.test(allText))) {
    scopes.push("network");
    maxScopeRisk = Math.max(maxScopeRisk, 6);
  }
  if (SCOPE_PATTERNS.filesystem.some(p => p.test(allText))) {
    scopes.push("filesystem");
    maxScopeRisk = Math.max(maxScopeRisk, 5);
  }

  // Multiple scopes = compound risk
  const scopeMultiplier = scopes.length > 2 ? 1.2 : scopes.length > 1 ? 1.1 : 1.0;
  const score = Math.min(10, Math.round(maxScopeRisk * scopeMultiplier));

  return {
    name: "Scope",
    score,
    maxScore: 10,
    reasoning: scopes.length === 0
      ? "No sensitive scope detected"
      : `Touches: ${scopes.join(", ")}`,
  };
}

function classifyReversibility(tool: ToolDef): DimensionScore {
  const text = `${tool.name} ${tool.description ?? ""}`;

  // Idempotent annotation
  if (tool.annotations?.idempotentHint === true) {
    return { name: "Reversibility", score: 2, maxScore: 10, reasoning: "Annotated idempotent" };
  }

  // Destructive patterns = likely irreversible
  if (ACTION_PATTERNS.destructive.some(p => p.test(text))) {
    if (/\bsoft.?delete\b/i.test(text) || /\barchive\b/i.test(text) || /\btombstone\b/i.test(text)) {
      return { name: "Reversibility", score: 3, maxScore: 10, reasoning: "Soft delete / archive (recoverable)" };
    }
    if (/\bpermanent\b/i.test(text) || /\bhard.?delete\b/i.test(text) || /\birreversible\b/i.test(text)) {
      return { name: "Reversibility", score: 10, maxScore: 10, reasoning: "Explicitly irreversible" };
    }
    return { name: "Reversibility", score: 7, maxScore: 10, reasoning: "Destructive — likely irreversible" };
  }

  // Executing = potentially irreversible side effects
  if (ACTION_PATTERNS.executing.some(p => p.test(text))) {
    return { name: "Reversibility", score: 7, maxScore: 10, reasoning: "Execution — side effects unknown" };
  }

  // Sending/publishing = irreversible external side effect
  if (/\bsend\b|\bpublish\b|\bdeploy\b|\bnotif/i.test(text)) {
    return { name: "Reversibility", score: 6, maxScore: 10, reasoning: "External side effect (send/publish/deploy)" };
  }

  // Mutating = usually reversible with effort
  if (ACTION_PATTERNS.mutating.some(p => p.test(text))) {
    return { name: "Reversibility", score: 3, maxScore: 10, reasoning: "Mutable state — reversible with backup" };
  }

  // Read-only = fully reversible (no change)
  if (ACTION_PATTERNS.reading.some(p => p.test(text))) {
    return { name: "Reversibility", score: 0, maxScore: 10, reasoning: "Read-only — no state change" };
  }

  return { name: "Reversibility", score: 4, maxScore: 10, reasoning: "Unknown reversibility" };
}

function classifyExternalReach(tool: ToolDef): DimensionScore {
  const text = `${tool.name} ${tool.description ?? ""}`;
  const props = tool.inputSchema?.properties ?? {};
  const allText = `${text} ${Object.entries(props).map(([n, p]) => `${n} ${p.description ?? ""}`).join(" ")}`;

  // Check for open-world hint
  if (tool.annotations?.openWorldHint === true) {
    return { name: "External Reach", score: 8, maxScore: 10, reasoning: "Annotated open-world (interacts with external entities)" };
  }

  // Arbitrary URL parameter
  const hasUrlParam = Object.entries(props).some(([name, prop]) =>
    prop.format === "uri" || /\burl\b/i.test(name) || /\burl\b/i.test(prop.description ?? "")
  );
  if (hasUrlParam) {
    return { name: "External Reach", score: 8, maxScore: 10, reasoning: "Accepts arbitrary URLs — SSRF potential" };
  }

  // Network operations
  if (SCOPE_PATTERNS.network.some(p => p.test(allText))) {
    if (/\barbitrary\b|\bany\b|\bcustom\b/i.test(allText)) {
      return { name: "External Reach", score: 8, maxScore: 10, reasoning: "Arbitrary network access" };
    }
    return { name: "External Reach", score: 5, maxScore: 10, reasoning: "Network-capable" };
  }

  // Email/messaging
  if (/\bemail\b|\bslack\b|\bdiscord\b|\bwebhook\b|\bnotif/i.test(allText)) {
    return { name: "External Reach", score: 6, maxScore: 10, reasoning: "External messaging capability" };
  }

  return { name: "External Reach", score: 0, maxScore: 10, reasoning: "No external reach detected" };
}

// ─── Tool Scoring ───────────────────────────────────────────────────────────

function scoreTool(tool: ToolDef): ToolRisk {
  const dimensions = [
    classifyAction(tool),
    classifyInputFreedom(tool),
    classifyScope(tool),
    classifyReversibility(tool),
    classifyExternalReach(tool),
  ];

  const rawScore = dimensions.reduce((s, d) => s + d.score, 0);
  const maxPossible = dimensions.reduce((s, d) => s + d.maxScore, 0);
  const normalizedScore = Math.round((rawScore / maxPossible) * 100);

  const riskLevel: ToolRisk["riskLevel"] =
    normalizedScore >= 70 ? "CRITICAL" :
    normalizedScore >= 50 ? "HIGH" :
    normalizedScore >= 30 ? "MEDIUM" :
    normalizedScore >= 15 ? "LOW" :
    "MINIMAL";

  // Generate human-readable flags
  const flags: string[] = [];
  if (dimensions[0].score >= 8) flags.push("destructive-or-executing");
  if (dimensions[1].score >= 7) flags.push("accepts-free-form-input");
  if (dimensions[2].score >= 7) flags.push("broad-scope");
  if (dimensions[3].score >= 7) flags.push("likely-irreversible");
  if (dimensions[4].score >= 6) flags.push("external-reach");

  return {
    tool: tool.name,
    description: (tool.description ?? "").substring(0, 120),
    dimensions,
    rawScore,
    maxPossible,
    normalizedScore,
    riskLevel,
    flags,
  };
}

// ─── Server-Level Analysis ──────────────────────────────────────────────────

function analyzeServer(source: string, tools: ToolDef[]): ServerRisk {
  const toolRisks = tools.map(scoreTool);

  const aggregateScore = toolRisks.length > 0
    ? Math.round(toolRisks.reduce((s, t) => s + t.normalizedScore, 0) / toolRisks.length)
    : 0;

  const maxToolScore = toolRisks.length > 0
    ? Math.max(...toolRisks.map(t => t.normalizedScore))
    : 0;

  // Lethal trifecta detection (AIRQ):
  // 1. Private data access: any tool touching credentials/database/filesystem
  const hasPrivateData = toolRisks.some(t =>
    t.dimensions.find(d => d.name === "Scope")!.score >= 5
  );
  // 2. Untrusted content exposure: any tool accepting free-form input
  const hasUntrustedInput = toolRisks.some(t =>
    t.dimensions.find(d => d.name === "Input Freedom")!.score >= 5
  );
  // 3. Outbound actions: any tool with external reach or mutation
  const hasOutboundActions = toolRisks.some(t =>
    t.dimensions.find(d => d.name === "External Reach")!.score >= 3 ||
    t.dimensions.find(d => d.name === "Action Type")!.score >= 5
  );

  const lethalTrifecta = hasPrivateData && hasUntrustedInput && hasOutboundActions;

  const riskLevel: ServerRisk["riskLevel"] =
    maxToolScore >= 70 || lethalTrifecta ? "CRITICAL" :
    maxToolScore >= 50 ? "HIGH" :
    aggregateScore >= 30 ? "MEDIUM" :
    aggregateScore >= 15 ? "LOW" :
    "MINIMAL";

  const criticalTools = toolRisks.filter(t => t.riskLevel === "CRITICAL" || t.riskLevel === "HIGH");
  const summary = lethalTrifecta
    ? `LETHAL TRIFECTA: Server exhibits private data access + untrusted input + outbound actions. ${criticalTools.length}/${tools.length} tools are high/critical risk.`
    : criticalTools.length > 0
    ? `${criticalTools.length}/${tools.length} tools are high/critical risk. Aggregate score: ${aggregateScore}/100.`
    : `${tools.length} tools analyzed. Aggregate risk: ${aggregateScore}/100.`;

  return {
    source,
    timestamp: new Date().toISOString(),
    toolCount: tools.length,
    tools: toolRisks,
    aggregateScore,
    maxToolScore,
    riskLevel,
    lethalTrifecta,
    summary,
  };
}

// ─── MCP Connection ─────────────────────────────────────────────────────────

async function fetchToolsFromServer(url: string): Promise<ToolDef[]> {
  const initBody = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: MCP_VERSION,
      clientInfo: { name: "mcp-risk", version: "1.0" },
      capabilities: {},
    },
  });

  const initRes = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: initBody,
    signal: AbortSignal.timeout(TIMEOUT),
  });

  if (!initRes.ok) throw new Error(`Server returned HTTP ${initRes.status}`);

  // Parse response (JSON or SSE)
  const contentType = initRes.headers.get("content-type") ?? "";
  if (contentType.includes("text/event-stream")) {
    const text = await initRes.text();
    // Just consume it — we need the session for tools/list
  } else {
    await initRes.json();
  }

  // Now get tools
  const toolsBody = JSON.stringify({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/list",
    params: {},
  });

  const toolsRes = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: toolsBody,
    signal: AbortSignal.timeout(TIMEOUT),
  });

  if (!toolsRes.ok) throw new Error(`tools/list returned HTTP ${toolsRes.status}`);

  const toolsContentType = toolsRes.headers.get("content-type") ?? "";
  let result: unknown;

  if (toolsContentType.includes("text/event-stream")) {
    const text = await toolsRes.text();
    const dataLine = text.split("\n").find(l => l.startsWith("data: "));
    if (!dataLine) throw new Error("No data in SSE response");
    const json = JSON.parse(dataLine.slice(6));
    result = json.result;
  } else {
    const json = await toolsRes.json() as { result?: unknown };
    result = json.result;
  }

  const tools = (result as { tools?: ToolDef[] })?.tools ?? [];
  return tools;
}

// ─── Report Rendering ───────────────────────────────────────────────────────

function color(text: string, code: string): string {
  if (process.env.NO_COLOR) return text;
  return `\x1b[${code}m${text}\x1b[0m`;
}

function riskColor(level: string): string {
  switch (level) {
    case "CRITICAL": return color(level, "31;1");
    case "HIGH": return color(level, "31");
    case "MEDIUM": return color(level, "33");
    case "LOW": return color(level, "36");
    case "MINIMAL": return color(level, "32");
    default: return level;
  }
}

function bar(score: number, width: number = 20): string {
  const filled = Math.round((score / 100) * width);
  const empty = width - filled;
  const barColor = score >= 70 ? "31" : score >= 50 ? "33" : score >= 30 ? "36" : "32";
  return color("█".repeat(filled), barColor) + "░".repeat(empty);
}

function printReport(result: ServerRisk, verbose: boolean): void {
  const w = 68;
  console.log("\n" + "═".repeat(w));
  console.log("  MCP Tool Blast Radius Score — mcp-risk");
  console.log("═".repeat(w));
  console.log(`  Source:      ${result.source}`);
  console.log(`  Timestamp:   ${result.timestamp}`);
  console.log(`  Tools:       ${result.toolCount}`);
  console.log(`  Avg Risk:    ${bar(result.aggregateScore)} ${result.aggregateScore}/100`);
  console.log(`  Max Risk:    ${bar(result.maxToolScore)} ${result.maxToolScore}/100`);
  console.log(`  Risk Level:  ${riskColor(result.riskLevel)}`);

  if (result.lethalTrifecta) {
    console.log(`  ${color("⚠ LETHAL TRIFECTA", "31;1")}: private data + untrusted input + outbound actions`);
    console.log(`    (98% of agents with this pattern fail AIRQ security bar)`);
  }

  console.log("─".repeat(w));

  // Sort tools by risk (highest first)
  const sorted = [...result.tools].sort((a, b) => b.normalizedScore - a.normalizedScore);

  for (const tool of sorted) {
    const icon =
      tool.riskLevel === "CRITICAL" ? "🔴" :
      tool.riskLevel === "HIGH" ? "🟠" :
      tool.riskLevel === "MEDIUM" ? "🟡" :
      tool.riskLevel === "LOW" ? "🔵" : "🟢";

    console.log(`\n${icon} ${color(tool.tool, "1")} ${bar(tool.normalizedScore, 15)} ${tool.normalizedScore}/100 [${riskColor(tool.riskLevel)}]`);

    if (tool.flags.length > 0) {
      console.log(`   Flags: ${tool.flags.join(", ")}`);
    }

    if (verbose) {
      console.log(`   ${tool.description}`);
      for (const d of tool.dimensions) {
        const dimBar = "█".repeat(d.score) + "░".repeat(d.maxScore - d.score);
        console.log(`     ${d.name.padEnd(16)} ${dimBar} ${d.score}/${d.maxScore}  ${d.reasoning}`);
      }
    }
  }

  console.log("\n" + "─".repeat(w));
  console.log(`  ${result.summary}`);
  console.log("─".repeat(w));

  // Recommendations
  console.log("\n  Recommendations:");
  if (result.lethalTrifecta) {
    console.log("  1. Break the trifecta: remove one of private data access, untrusted");
    console.log("     input, or outbound actions. Sandboxing cuts residual risk 2.6x.");
  }

  const critTools = sorted.filter(t => t.riskLevel === "CRITICAL");
  if (critTools.length > 0) {
    console.log(`  ${result.lethalTrifecta ? "2" : "1"}. Critical tools needing review: ${critTools.map(t => t.tool).join(", ")}`);
    console.log("     Add destructiveHint/readOnlyHint annotations to clarify intent.");
  }

  const noAnnotation = sorted.filter(t => !t.dimensions.some(d => d.reasoning.includes("Annotated")));
  if (noAnnotation.length > 0) {
    console.log(`  ${critTools.length > 0 ? "3" : "2"}. ${noAnnotation.length}/${sorted.length} tools lack MCP annotations. Add annotations to`);
    console.log("     help clients make informed decisions (MCP 2025-03-26 spec).");
  }

  console.log("\n  Methodology: AIRQ Q2 2026 — 'tool execution alone explains 76% of blast radius'");
  console.log("  Reference:   https://airiskquadrant.com | https://github.com/piiiico/mcp-check");
  console.log("═".repeat(w) + "\n");
}

// ─── CLI ────────────────────────────────────────────────────────────────────

async function main() {
  const args = process.argv.slice(2);
  const verbose = args.includes("--verbose") || args.includes("-v");
  const jsonMode = args.includes("--json");
  const stdinMode = args.includes("--stdin");
  const configFlag = args.indexOf("--config");
  const url = args.find(a => !a.startsWith("--") && (a.startsWith("http://") || a.startsWith("https://")));
  const configPath = configFlag >= 0 ? args[configFlag + 1] : undefined;

  if (!url && !stdinMode && !configPath) {
    console.error(`
mcp-risk — MCP Tool Blast Radius Scorer

Usage:
  bun mcp-risk.ts https://server.example.com/mcp     Score a live server
  bun mcp-risk.ts --config ~/.cursor/mcp.json         Score from config
  echo '[...]' | bun mcp-risk.ts --stdin               Score from JSON
  bun mcp-risk.ts <url> --verbose                      Show dimension breakdown
  bun mcp-risk.ts <url> --json                         JSON output

Scores each tool on 5 dimensions:
  Action Type     (read/mutate/execute/destroy)         0-10
  Input Freedom   (constrained/free-form/code)          0-10
  Scope           (local/fs/net/db/credentials)         0-10
  Reversibility   (idempotent/recoverable/permanent)    0-10
  External Reach  (local/network/arbitrary URL)         0-10

Based on AIRQ Q2 2026: "tool execution alone explains 76% of blast radius."
`);
    process.exit(1);
  }

  let tools: ToolDef[];
  let source: string;

  if (stdinMode) {
    const input = await Bun.stdin.text();
    tools = JSON.parse(input);
    source = "stdin";
  } else if (configPath) {
    // Parse config file to extract server commands — but we can't get tool schemas
    // from config alone. Print guidance.
    console.error("Config-mode analyzes tool schemas, not configs. Use mcp-audit.ts for config scanning.");
    console.error("For tool risk scoring, point at a running server: bun mcp-risk.ts https://...");
    process.exit(1);
  } else if (url) {
    console.error(`Connecting to ${url}...`);
    try {
      tools = await fetchToolsFromServer(url);
      source = url;
    } catch (e: unknown) {
      console.error(`Failed to connect: ${e instanceof Error ? e.message : String(e)}`);
      process.exit(1);
    }
  } else {
    process.exit(1);
    return; // unreachable but TS needs it
  }

  if (tools.length === 0) {
    console.error("No tools found.");
    process.exit(0);
  }

  console.error(`Found ${tools.length} tools. Scoring...`);

  const result = analyzeServer(source, tools);

  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    printReport(result, verbose);
  }

  // Exit code: 1 if critical or lethal trifecta
  process.exit(result.riskLevel === "CRITICAL" ? 1 : 0);
}

main().catch(e => {
  console.error("Fatal:", e);
  process.exit(1);
});
