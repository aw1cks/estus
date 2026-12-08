/**
 * Estus approval guard for OMP (oh-my-pi).
 *
 * PURPOSE
 *   Estus gates risky tool calls behind a confirmation prompt whenever the
 *   effective policy sets `require_confirmation_above` or
 *   `require_confirmation_for_probes` (per profile, strictest wins). By default
 *   Estus asks through MCP elicitation. When the server runs
 *   with `estus --confirm-mode=external`, Estus does NOT prompt: it trusts the
 *   client to have confirmed. This extension is that client-side gate: it
 *   intercepts every Estus tool call in OMP, asks `estus auth can-i --json`
 *   whether the call needs confirmation, and shows OMP's native approval
 *   dialog (title, Ctrl+O for full details) before the call is dispatched.
 *
 * THREAT MODEL
 *   `--confirm-mode=external` relies on this extension being loaded in EVERY
 *   OMP session that uses that server entry. Without it, calls that policy
 *   marks as needing confirmation run unconfirmed. The flag is a CLI argument
 *   of the server launch (not an estus.toml key) precisely so other clients
 *   that share the same config keep their elicitation prompts.
 *   - `tool_call` handlers run before OMP's own approval resolver, so the guard
 *     enforces under `--yolo` / `--auto-approve` and in headless subagents.
 *   - Fail closed: a failed policy lookup (spawn error, timeout, exit code other
 *     than 0/1, empty or malformed JSON) never auto-approves. With a UI the user
 *     is asked anyway, with a warning; without a UI the call is blocked.
 *   - Only `"once"` from the dialog counts as approval. The guard never offers
 *     `session` or `grants`, so one approval covers exactly one call.
 *   - Calls the policy denies are blocked in the guard (never passed through
 *     unprompted to a potentially stale `--confirm-mode=external` server).
 *   - Tools without a string `host` argument (local control tools such as
 *     observe_targets or inspect_output, and controller tools) are not gated.
 *   - One extension instance guards ONE server entry (prefix match on the
 *     sanitized server name). If another MCP server shares that prefix (for
 *     example `estus-dev` under `estus`), list it in `ESTUS_OMP_SIBLINGS` (or
 *     use non-overlapping names); unrecognized tool names that still match
 *     this server's prefix fail closed with a mismatch warning instead of
 *     silently passing through unconfirmed.
 *   - Prompt text is derived from model-controlled arguments; control and
 *     bidi characters are escaped and continuation lines are indented so a
 *     value cannot forge extra `Key: value` lines.
 *
 * CONFIGURATION (each: environment > value baked in at build time > default)
 *   ESTUS_OMP_BIN     estus executable             default `estus` on PATH
 *   ESTUS_OMP_CONFIG  estus.toml passed as --config
 *                     default $XDG_CONFIG_HOME/estus/estus.toml,
 *                     else ~/.config/estus/estus.toml
 *   ESTUS_OMP_SERVER   MCP server name in OMP     default `estus`
 *   ESTUS_OMP_SIBLINGS Comma-separated sibling MCP server names whose tool
 *                      prefixes overlap `ESTUS_OMP_SERVER` (e.g. `estus-dev`)
 *   OMP names MCP tools `mcp__<sanitized_server>_<tool>`; the sanitized name is
 *   lowercase with every character outside [a-z0-9_] replaced by `_`, repeated
 *   `_` collapsed and edge `_` trimmed (`estus-dev` -> `mcp__estus_dev_`).
 *   The three BAKED_* constants below are placeholders that a Nix build
 *   substitutes; a value that still looks like an `@name@` token is "not baked".
 *
 * INSTALL
 *   Copy or symlink this file to `<agentDir>/extensions/estus-approval-guard.ts`
 *   (default agentDir `~/.omp/agent`; with PI_CONFIG_DIR=.config/omp it is
 *   `~/.config/omp/agent`), or list its path under `extensions:` in
 *   `<agentDir>/config.yml`. Then launch the server with
 *   `estus --config <cfg> --confirm-mode=external` in the OMP MCP entry.
 *   No dependencies: the only import is a type-only one, erased at load.
 *
 * OUTPUT
 *   The extension also handles `tool_result` for the guarded server: a command
 *   reply (`stdout`/`stderr` strings under `data`, as `exec_command`,
 *   `exec_argv` and `exec_sudo` return) becomes plain text, so OMP's bash
 *   display does not cut the escaped one-line JSON. `details` is untouched.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { Buffer } from "node:buffer";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

const BAKED_ESTUS_BIN = "@estusBin@";
const BAKED_ESTUS_CONFIG = "@estusConfig@";
const BAKED_SERVER_NAME = "@serverName@";

// ---------------------------------------------------------------------------
// Minimal local views of the OMP extension API (the real types are the
// contract; these cover only what the guard touches).
// ---------------------------------------------------------------------------

export interface ToolCallEvent {
  toolName: string;
  input: Record<string, unknown>;
  toolCallId?: string;
}

export interface ApprovalPrompt {
  /** Newline-joined lines; the first line is the dialog title. */
  compact: string;
  /** Shown on Ctrl+O; its first line is also the title. */
  full?: string;
}

export interface GuardContext {
  hasUI: boolean;
  agent?: { kind: "main" | "sub" };
  ui?: {
    approve?: (prompt: ApprovalPrompt, options?: unknown) => Promise<unknown>;
    confirm?: (title: string, message: string, options?: unknown) => Promise<boolean>;
  };
}

export type ToolCallResult = { block: true; reason: string } | undefined;

export interface ToolResultEvent {
  toolName: string;
  input?: Record<string, unknown>;
  content: unknown;
  isError?: boolean;
}

export type ToolResultPatch = { content: unknown[] } | undefined;

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

export interface Settings {
  bin: string;
  config: string;
  server: string;
  siblings: string[];
}

/** True for a placeholder that was not substituted at build time. */
function isUnbaked(value: string): boolean {
  // Pattern, not equality with the literal token: substitution rewrites every
  // occurrence of the token, including one used in a comparison.
  return value === "" || /^@[A-Za-z][A-Za-z0-9]*@$/.test(value);
}

export function resolveSettings(
  env: Record<string, string | undefined>,
  baked: { bin: string; config: string; server: string },
  home: string = homedir(),
): Settings {
  const pick = (override: string | undefined, bakedValue: string, fallback: () => string) =>
    override || (isUnbaked(bakedValue) ? fallback() : bakedValue);
  const siblings = (env.ESTUS_OMP_SIBLINGS ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");
  return {
    bin: pick(env.ESTUS_OMP_BIN, baked.bin, () => "estus"),
    config: pick(
      env.ESTUS_OMP_CONFIG,
      baked.config,
      () => env.ESTUS_CONFIG || join(env.XDG_CONFIG_HOME || join(home, ".config"), "estus", "estus.toml"),
    ),
    server: pick(env.ESTUS_OMP_SERVER, baked.server, () => "estus"),
    siblings,
  };
}

/** OMP's MCP tool-name prefix for a server name, e.g. `mcp__estus_dev_`. */
export function toolPrefix(server: string): string {
  const sanitized = server
    .toLowerCase()
    .replace(/[^a-z0-9_]/g, "_")
    .replace(/_+/g, "_")
    .replace(/^_+|_+$/g, "");
  return `mcp__${sanitized}_`;
}

// ---------------------------------------------------------------------------
// can-i lookup
// ---------------------------------------------------------------------------

export interface PolicyMatch {
  source: string;
  profile?: string;
  reason?: string;
}

export interface Decision {
  allowed: boolean;
  knownTool: boolean | null;
  resolutionFailed: boolean;
  requiresConfirmation: boolean;
  tier: string | null;
  confirmationSource: string | null;
  resolvedSshHostname: string | null;
  matched: PolicyMatch[];
  reason: string | null;
}

/** Raw outcome of one `estus auth can-i --json` run. */
export interface CanIResult {
  exitCode: number | null;
  stdout: string;
  stderr?: string;
  signal?: string | null;
}

const CAN_I_TIMEOUT_MS = 10_000;
const CAN_I_MAX_BYTES = 256 * 1024;

/** Run `estus auth can-i` with argv (no shell), bounded time and output. */
export function spawnCanI(
  settings: Pick<Settings, "bin" | "config">,
  tool: string,
  host: string,
  limits: { timeoutMs?: number; maxBytes?: number } = {},
): Promise<CanIResult> {
  const timeoutMs = limits.timeoutMs ?? CAN_I_TIMEOUT_MS;
  const maxBytes = limits.maxBytes ?? CAN_I_MAX_BYTES;
  const { promise, resolve, reject } = Promise.withResolvers<CanIResult>();
  // `--` keeps a model-supplied host such as `--help` from being parsed as a flag.
  const argv = ["--config", settings.config, "auth", "can-i", "--json", "--", tool, host];
  let child: ChildProcess;
  try {
    child = spawn(settings.bin, argv, { stdio: ["ignore", "pipe", "pipe"], shell: false, windowsHide: true });
  } catch (error) {
    reject(error);
    return promise;
  }
  // A promise settles once; later resolve/reject calls are no-ops.
  const abort = (error: Error) => {
    reject(error);
    child.kill("SIGKILL");
  };
  const timer = setTimeout(() => abort(new Error(`timed out after ${timeoutMs} ms`)), timeoutMs);
  const out: Buffer[] = [];
  const err: Buffer[] = [];
  let outBytes = 0;
  let errBytes = 0;
  child.stdout?.on("data", (chunk: Buffer) => {
    outBytes += chunk.length;
    if (outBytes > maxBytes) abort(new Error(`output exceeded ${maxBytes} bytes`));
    else out.push(chunk);
  });
  child.stderr?.on("data", (chunk: Buffer) => {
    if (errBytes < 4096) err.push(chunk);
    errBytes += chunk.length;
  });
  child.on("error", reject);
  child.on("close", (exitCode, signal) =>
    resolve({
      exitCode,
      signal,
      stdout: Buffer.concat(out).toString("utf8"),
      stderr: Buffer.concat(err).toString("utf8").slice(0, 4096),
    }),
  );
  return promise.finally(() => clearTimeout(timer));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringOrNull(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

/** Validate a can-i run. Throws with a human-readable reason on any failure. */
export function parseCanI(result: CanIResult): Decision {
  if (result.exitCode === null) {
    throw new Error(result.signal ? `estus was terminated by ${result.signal}` : "estus did not exit normally");
  }
  if (result.exitCode !== 0 && result.exitCode !== 1) {
    const detail = (result.stderr ?? "").trim().split("\n")[0]?.slice(0, 200);
    throw new Error(`estus exited with code ${result.exitCode}${detail ? `: ${detail}` : ""}`);
  }
  if (result.stdout.trim() === "") throw new Error("estus printed no output");
  let json: unknown;
  try {
    json = JSON.parse(result.stdout);
  } catch {
    throw new Error("estus printed invalid JSON");
  }
  if (!isRecord(json)) throw new Error("estus output is not a JSON object");
  if (typeof json.allowed !== "boolean") throw new Error('estus output lacks boolean "allowed"');
  if (typeof json.requires_confirmation !== "boolean") {
    throw new Error('estus output lacks boolean "requires_confirmation"');
  }
  if (json.allowed !== (result.exitCode === 0)) {
    throw new Error(`estus exit code ${result.exitCode} contradicts "allowed": ${json.allowed}`);
  }
  const matched: PolicyMatch[] = [];
  if (Array.isArray(json.matched)) {
    for (const item of json.matched) {
      if (!isRecord(item) || typeof item.source !== "string") continue;
      matched.push({
        source: item.source,
        profile: typeof item.profile === "string" ? item.profile : undefined,
        reason: typeof item.reason === "string" ? item.reason : undefined,
      });
    }
  }
  return {
    allowed: json.allowed,
    knownTool: typeof json.known_tool === "boolean" ? json.known_tool : null,
    resolutionFailed: json.resolution_failed === true,
    requiresConfirmation: json.requires_confirmation,
    tier: stringOrNull(json.tier),
    confirmationSource: stringOrNull(json.confirmation_source),
    resolvedSshHostname: stringOrNull(json.resolved_ssh_hostname),
    matched,
    reason: stringOrNull(json.reason),
  };
}

// ---------------------------------------------------------------------------
// Prompt formatting
// ---------------------------------------------------------------------------

const COMPACT_COMMAND_MAX = 400;
const COMPACT_VALUE_MAX = 200;
const COMPACT_CONTENT_LINES = 6;

export interface FormattedPrompt {
  title: string;
  /** Title plus truncated detail lines (for `ApprovalPrompt.compact`). */
  compact: string;
  /** Title plus untruncated detail lines (for `ApprovalPrompt.full`). */
  full: string;
  /** Untruncated detail lines without the title (for the `confirm` fallback). */
  body: string;
}

/** Make a value safe to show: no terminal control, zero-width, bidi, filler, variation, or tag characters. */
function escapeControl(text: string): string {
  return text.replace(
    // Matches `src/server/confirmation.rs::is_unsafe_control`.
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb]|[\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/gu,
    (ch) => {
      const code = ch.codePointAt(0) ?? 0;
      return code <= 0xffff ? `\\u${code.toString(16).padStart(4, "0")}` : `\\u{${code.toString(16)}}`;
    },
  );
}

function oneLine(text: string): string {
  return escapeControl(text).replace(/\n/g, "\\n").replace(/\t/g, " ");
}

function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max)}… (+${text.length - max} chars)` : text;
}

/** `Key: value`; continuation lines are indented so they cannot pose as keys. */
function entry(key: string, value: string): string {
  return `${oneLine(key)}: ${escapeControl(value).replace(/\n/g, "\n  ")}`;
}

function shellQuote(arg: string): string {
  if (arg === "") return "''";
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(arg) ? arg : `'${arg.replace(/'/g, `'\\''`)}'`;
}

function scalar(value: unknown): string {
  if (typeof value === "string") return value;
  if (value === null || typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

function* flatten(key: string, value: unknown): Generator<[string, string]> {
  if (isRecord(value)) {
    const entries = Object.entries(value);
    if (entries.length === 0) yield [key, "{}"];
    for (const [child, inner] of entries) yield* flatten(`${key}.${child}`, inner);
  } else {
    yield [key, scalar(value)];
  }
}

function contentPreview(content: string, compact: boolean): string {
  if (!compact) return content;
  const lines = content.split("\n");
  const shown = lines.slice(0, COMPACT_CONTENT_LINES).map((line) => truncate(line, COMPACT_VALUE_MAX));
  if (lines.length <= COMPACT_CONTENT_LINES) return shown.join("\n");
  const hiddenBytes =
    Buffer.byteLength(content, "utf8") -
    Buffer.byteLength(lines.slice(0, COMPACT_CONTENT_LINES).join("\n"), "utf8");
  return `${shown.join("\n")}\n… (+${lines.length - COMPACT_CONTENT_LINES} lines, ${hiddenBytes} bytes)`;
}

/** Dialog title: `Estus <tool> (<tier>) → <host> [<label>] (ssh: <resolved>)`. */
export function formatTitle(tool: string, host: string, decision?: Decision): string {
  const tier = decision?.tier ?? "?";
  const groups: string[] = [];
  const profiles: string[] = [];
  for (const match of decision?.matched ?? []) {
    const group = /^group "(.*)"$/.exec(match.source);
    if (group?.[1]) groups.push(group[1]);
    if (match.profile) profiles.push(match.profile);
  }
  const label = [...new Set(groups.length > 0 ? groups : profiles)].join(", ");
  const resolved = decision?.resolvedSshHostname;
  return oneLine(
    `Estus ${tool} (${tier}) → ${host}${label ? ` [${label}]` : ""}` +
      (resolved && resolved !== host ? ` (ssh: ${resolved})` : ""),
  );
}

function detailLines(
  tool: string,
  input: Record<string, unknown>,
  decision: Decision | undefined,
  compact: boolean,
  warning: string | undefined,
): string[] {
  const lines: string[] = [];
  const used = new Set<string>();
  const str = (key: string): string | undefined => {
    const value = input[key];
    return typeof value === "string" ? value : undefined;
  };
  const take = (key: string): string | undefined => {
    const value = str(key);
    if (value !== undefined) used.add(key);
    return value;
  };
  const limit = (text: string, max: number) => (compact ? truncate(text, max) : text);

  if (warning) lines.push(entry("Warning", warning));

  const host = take("host");
  if (host !== undefined) {
    const resolved = decision?.resolvedSshHostname;
    lines.push(entry("Host", resolved && resolved !== host ? `${host} (ssh: ${resolved})` : host));
  }
  if (decision?.confirmationSource) lines.push(entry("Policy", decision.confirmationSource));
  lines.push(entry("Tool", `${tool} (${decision?.tier ?? "?"})`));

  if (tool === "exec_sudo") {
    used.add("user");
    lines.push(entry("Run as", `${str("user") || "root"} (sudo -n)`));
  }
  const shell = take("shell");
  if (shell !== undefined) lines.push(entry("Shell", shell));
  const cwd = take("cwd");
  if (cwd !== undefined) lines.push(entry("Cwd", limit(cwd, COMPACT_VALUE_MAX)));
  const command = take("command");
  if (command !== undefined) lines.push(entry("Command", limit(command, COMPACT_COMMAND_MAX)));
  const argv = input.argv;
  if (Array.isArray(argv) && argv.every((arg) => typeof arg === "string")) {
    used.add("argv");
    lines.push(entry("Argv", limit(argv.map(shellQuote).join(" "), COMPACT_COMMAND_MAX)));
  }

  const overwrite = input.overwrite === true ? " (overwrite)" : "";
  if (typeof input.overwrite === "boolean") used.add("overwrite");
  const encoding = str("encoding");
  if (encoding !== undefined) used.add("encoding");
  const encodingSuffix = encoding && encoding !== "utf8" ? ` (encoding: ${encoding})` : "";

  const source = str("source");
  const destination = str("destination");
  const path = take("path");
  if (source !== undefined && destination !== undefined) {
    used.add("source");
    used.add("destination");
    lines.push(
      entry(
        "Move",
        `${limit(source, COMPACT_VALUE_MAX)} -> ${limit(destination, COMPACT_VALUE_MAX)}${overwrite}`,
      ),
    );
  }
  if (path !== undefined) {
    lines.push(entry("Path", `${limit(path, COMPACT_VALUE_MAX)}${overwrite}${encodingSuffix}`));
  }
  const content = take("content");
  if (content !== undefined) lines.push(entry("Content", contentPreview(content, compact)));

  const stdin = input.stdin;
  if (stdin !== undefined && stdin !== null) {
    used.add("stdin");
    if (typeof stdin === "string") lines.push(entry("Stdin", `${Buffer.byteLength(stdin, "utf8")} bytes`));
  } else if (stdin === null) {
    used.add("stdin");
  }
  if (typeof input.timeout_secs === "number") {
    used.add("timeout_secs");
    lines.push(entry("Timeout", `${input.timeout_secs}s`));
  }
  if (typeof input.retain_output === "boolean") {
    used.add("retain_output");
    if (input.retain_output) lines.push(entry("Retain output", "yes"));
  }

  for (const [key, value] of Object.entries(input)) {
    if (used.has(key)) continue;
    for (const [flatKey, flatValue] of flatten(key, value)) {
      lines.push(entry(flatKey, limit(flatValue, COMPACT_VALUE_MAX)));
    }
  }
  return lines;
}

/**
 * Build the approval prompt for an Estus call. `decision` is undefined when the
 * policy lookup failed; `warning` then carries the reason and is shown first.
 */
export function formatPrompt(
  tool: string,
  input: Record<string, unknown>,
  decision?: Decision,
  warning?: string,
): FormattedPrompt {
  const host = typeof input.host === "string" ? input.host : "?";
  const title = formatTitle(tool, host, decision);
  const compact = [title, ...detailLines(tool, input, decision, true, warning)].join("\n");
  const body = detailLines(tool, input, decision, false, warning).join("\n");
  return { title, compact, full: `${title}\n${body}`, body };
}

// ---------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------

export type ConfigStamp = { mtimeMs: number; size: number } | string;

export interface GuardDeps {
  /** Sanitized-name source: the MCP server name as configured in OMP. */
  serverName: string;
  /** Sibling MCP server names whose prefixes overlap `serverName` and have their own guard. */
  siblingServers?: string[];
  runCanI: (tool: string, host: string) => Promise<CanIResult>;
  /** Config (and drop-in) identity for cache invalidation; undefined when unreadable. */
  statConfig: () => ConfigStamp | undefined;
  /** Optional clock override for deterministic TTL tests. */
  now?: () => number;
}

function parseTomlDocument(text: string): Record<string, unknown> | undefined {
  const maybeBun: unknown = Reflect.get(globalThis, "Bun");
  if (isRecord(maybeBun) && isRecord(maybeBun.TOML) && typeof maybeBun.TOML.parse === "function") {
    try {
      const parsed: unknown = maybeBun.TOML.parse(text);
      if (isRecord(parsed)) return parsed;
    } catch {
      return undefined;
    }
  }
  const fallback: Record<string, unknown> = {};
  for (const key of ["profiles_dir", "groups_dir", "targets_dir"]) {
    const match = text.match(new RegExp(`^\\s*${key}\\s*=\\s*(?:"([^"\\n]+)"|'([^'\\n]+)')`, "m"));
    const raw = match?.[1] ?? match?.[2];
    if (raw) fallback[key] = raw;
  }
  return fallback;
}

/**
 * Fingerprint `configPath` plus any configured `profiles_dir`, `groups_dir`,
 * `targets_dir`, `catalog.root`/`ESTUS_CATALOG_ROOT`, and SSH config file so
 * live policy or SSH alias edits invalidate the guard's decision cache.
 */
export function statConfigTree(
  configPath: string,
  env: Record<string, string | undefined> = process.env,
  home: string = homedir(),
  cwd: string = process.cwd(),
): string | undefined {
  try {
    const root = statSync(configPath);
    const parts = [`${root.mtimeMs}:${root.size}`];
    const parsed = parseTomlDocument(readFileSync(configPath, "utf8"));
    const baseDir = dirname(configPath);
    for (const key of ["profiles_dir", "groups_dir", "targets_dir"]) {
      const raw = parsed && typeof parsed[key] === "string" ? (parsed[key] as string) : undefined;
      if (!raw) continue;
      const dirPath = isAbsolute(raw) ? raw : join(baseDir, raw);
      try {
        const dirStat = statSync(dirPath);
        parts.push(`${key}:${dirStat.mtimeMs}`);
        for (const name of readdirSync(dirPath).filter((entry) => entry.endsWith(".toml")).sort()) {
          try {
            const entryStat = statSync(join(dirPath, name));
            parts.push(`${key}/${name}:${entryStat.mtimeMs}:${entryStat.size}`);
          } catch {
            parts.push(`${key}/${name}:unstat`);
          }
        }
      } catch {
        parts.push(`${key}:unstat`);
      }
    }
    const catalogTable = parsed && isRecord(parsed.catalog) ? parsed.catalog : undefined;
    const rawCatalogRoot =
      typeof catalogTable?.root === "string"
        ? catalogTable.root
        : env.ESTUS_CATALOG_ROOT || undefined;
    // Both `[catalog].root` and `ESTUS_CATALOG_ROOT` resolve against `baseDir`
    // in `src/config/loading.rs::resolve_selection`.
    const catalogPath = rawCatalogRoot
      ? isAbsolute(rawCatalogRoot)
        ? rawCatalogRoot
        : join(baseDir, rawCatalogRoot)
      : undefined;
    if (catalogPath) {
      try {
        const manifestStat = statSync(join(catalogPath, "catalog.json"));
        parts.push(`catalog:${manifestStat.mtimeMs}:${manifestStat.size}`);
      } catch {
        parts.push("catalog:unstat");
      }
    }
    const sshTable = parsed && isRecord(parsed.ssh) ? parsed.ssh : undefined;
    const sshConfigPath = env.ESTUS_SSH_CONFIG
      ? isAbsolute(env.ESTUS_SSH_CONFIG)
        ? env.ESTUS_SSH_CONFIG
        : join(cwd, env.ESTUS_SSH_CONFIG)
      : typeof sshTable?.config_file === "string"
        ? isAbsolute(sshTable.config_file)
          ? sshTable.config_file
          : join(baseDir, sshTable.config_file)
        : join(home, ".ssh", "config");
    try {
      const sshStat = statSync(sshConfigPath);
      parts.push(`ssh:${sshStat.mtimeMs}:${sshStat.size}`);
    } catch {
      parts.push("ssh:absent");
    }
    return parts.join("|");
  } catch {
    return undefined;
  }
}

function block(reason: string): ToolCallResult {
  return { block: true, reason };
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export type ToolCallGuard = (event: ToolCallEvent, ctx: GuardContext) => Promise<ToolCallResult>;

const RESERVED_TIER_PREFIX = /^(?:observe|inspect|preview|change|exec)_/;
/** Matches the server's 60s `ssh -G` hostname TTL so edits in SSH `Include` files expire promptly. */
const DECISION_CACHE_TTL_MS = 60_000;

export function createGuard(deps: GuardDeps): ToolCallGuard {
  const prefix = toolPrefix(deps.serverName);
  const now = deps.now ?? Date.now;
  // Reject any sibling whose suffix collides with a reserved Estus tier prefix
  // (every Estus builtin and binding starts with one of these five prefixes).
  const siblingPrefixes = (deps.siblingServers ?? [])
    .map(toolPrefix)
    .filter((sibling) => {
      if (sibling === prefix || !sibling.startsWith(prefix)) return false;
      return !RESERVED_TIER_PREFIX.test(sibling.slice(prefix.length));
    });
  const cache = new Map<string, { decision: Decision; expiresAt: number }>();
  const inflight = new Map<string, Promise<Decision>>();
  let cacheStamp: string | undefined;
  const lookup = (tool: string, host: string): Promise<Decision> => {
    const rawStamp = deps.statConfig();
    const stamp =
      rawStamp === undefined
        ? undefined
        : typeof rawStamp === "string"
          ? rawStamp
          : `${rawStamp.mtimeMs}:${rawStamp.size}`;
    if (stamp !== cacheStamp) {
      cache.clear();
      cacheStamp = stamp;
    }
    const key = `${stamp ?? "unstat"}\0${host}\0${tool}`;
    const current = now();
    if (stamp) {
      const hit = cache.get(key);
      if (hit && hit.expiresAt > current) return Promise.resolve(hit.decision);
      if (hit) cache.delete(key);
    }
    const pending = inflight.get(key);
    if (pending) return pending;
    const run = deps
      .runCanI(tool, host)
      .then(parseCanI)
      .then((decision) => {
        if (stamp && stamp === cacheStamp && !decision.resolutionFailed) {
          cache.set(key, { decision, expiresAt: now() + DECISION_CACHE_TTL_MS });
        }
        return decision;
      })
      .finally(() => inflight.delete(key));
    inflight.set(key, run);
    return run;
  };

  return async (event, ctx) => {
    if (typeof event.toolName !== "string" || !event.toolName.startsWith(prefix)) return undefined;
    const tool = event.toolName.slice(prefix.length);
    if (!RESERVED_TIER_PREFIX.test(tool) && siblingPrefixes.some((sibling) => event.toolName.startsWith(sibling))) {
      return undefined;
    }
    const input = isRecord(event.input) ? event.input : {};
    const host = input.host;
    if (!tool || typeof host !== "string" || host === "") return undefined;

    let decision: Decision | undefined;
    let failure: string | undefined;
    try {
      decision = await lookup(tool, host);
    } catch (error) {
      failure = messageOf(error);
    }
    if (decision && decision.allowed && !decision.requiresConfirmation && !decision.resolutionFailed) {
      return undefined;
    }

    const where = `${tool} on ${host}`;
    if (decision?.resolutionFailed) {
      return block(
        `Estus ${where} blocked: SSH hostname resolution failed (${decision.reason ?? "unresolved"}).`,
      );
    }
    const unknownTool =
      decision !== undefined &&
      !decision.allowed &&
      (decision.knownTool === false ||
        (decision.knownTool === null && decision.tier === null && decision.reason === "unknown or unpublished tool"));
    if (decision && !decision.allowed && !unknownTool) {
      return block(`Estus ${where} denied by policy (${decision.reason ?? "denied"}).`);
    }
    if (!ctx.hasUI) {
      return block(
        unknownTool
          ? `Estus tool "${tool}" is unknown under server "${deps.serverName}" ` +
              "(check ESTUS_OMP_SERVER or ESTUS_OMP_SIBLINGS) and no interactive UI is available to confirm it."
          : decision
            ? `Estus ${where} requires confirmation (${decision.confirmationSource ?? "policy"}), ` +
                "but no interactive UI is available to confirm it."
            : `Estus policy lookup failed for ${where} (${failure}); confirmation cannot be ruled out ` +
                "and no interactive UI is available to confirm it.",
      );
    }

    const warning = unknownTool
      ? `Unknown Estus tool "${tool}" (check ESTUS_OMP_SERVER or ESTUS_OMP_SIBLINGS); confirm manually.`
      : failure === undefined
        ? undefined
        : `Estus policy lookup failed (${failure}); confirm manually.`;
    const prompt = formatPrompt(tool, input, unknownTool ? undefined : decision, warning);
    let approved = false;
    try {
      if (typeof ctx.ui?.approve === "function") {
        // Only "once" approves; never offer `session` or `grants`.
        approved = (await ctx.ui.approve({ compact: prompt.compact, full: prompt.full })) === "once";
      } else if (typeof ctx.ui?.confirm === "function") {
        approved = (await ctx.ui.confirm(prompt.title, prompt.body)) === true;
      } else {
        return block(`Estus ${where} needs confirmation, but this OMP build offers no approval dialog.`);
      }
    } catch (error) {
      return block(`Estus ${where}: approval dialog failed (${messageOf(error)}).`);
    }
    return approved ? undefined : block(`Estus ${where} denied by user.`);
  };
}

// ---------------------------------------------------------------------------
// Command output formatting
// ---------------------------------------------------------------------------

/** One-line summary of a command reply: tool, host, outcome, duration, flags. */
function commandSummary(
  tool: string,
  host: string | undefined,
  data: Record<string, unknown>,
  error: unknown,
): string {
  const exitCode = typeof data.exit_code === "number" ? data.exit_code : undefined;
  const termination = typeof data.termination === "string" ? data.termination : undefined;
  const signal = typeof data.signal === "number" ? data.signal : undefined;
  const outcome: string[] = [];
  if (exitCode !== undefined && (termination === undefined || termination === "exited")) {
    outcome.push(`exit ${exitCode}`);
  } else {
    outcome.push(termination ?? "no exit status");
    if (exitCode !== undefined) outcome.push(`exit ${exitCode}`);
    if (signal !== undefined) outcome.push(`signal ${signal}`);
  }
  if (typeof data.duration_ms === "number") outcome.push(`${data.duration_ms} ms`);
  for (const stream of ["stdout", "stderr"]) {
    if (data[`${stream}_truncated`] === true) outcome.push(`${stream} truncated`);
    if (data[`${stream}_lossy`] === true) outcome.push(`${stream} lossy`);
  }
  if (data.remote_may_still_be_running === true) outcome.push("remote may still be running");
  if (isRecord(error) && typeof error.code === "string") outcome.push(`error ${error.code}`);
  return `${oneLine(tool)}${host ? ` on ${oneLine(host)}` : ""}: ${outcome.join(", ")}`;
}

/**
 * Rewrite a command reply (`stdout`/`stderr` strings under `data`) from the
 * guarded server into plain text. Estus returns one compact JSON line in which
 * both streams are escaped strings, which OMP's bash display cuts at 768 bytes.
 * Anything else, or any failure, is left untouched. `details` is not part of
 * the patch, so the structured reply stays available to renderers.
 */
export function formatCommandResult(serverName: string, event: ToolResultEvent): ToolResultPatch {
  try {
    const prefix = toolPrefix(serverName);
    if (typeof event.toolName !== "string" || !event.toolName.startsWith(prefix)) return undefined;
    const tool = event.toolName.slice(prefix.length);
    if (!tool || !Array.isArray(event.content)) return undefined;
    const first: unknown = event.content[0];
    if (!isRecord(first) || first.type !== "text" || typeof first.text !== "string") return undefined;

    const reply: unknown = JSON.parse(first.text);
    if (!isRecord(reply) || !isRecord(reply.data)) return undefined;
    const { stdout, stderr, ...rest } = reply.data;
    if (typeof stdout !== "string" || typeof stderr !== "string") return undefined;

    const input = isRecord(event.input) ? event.input : {};
    const host =
      typeof input.host === "string" && input.host !== ""
        ? input.host
        : typeof rest.host === "string"
          ? rest.host
          : undefined;
    const meta: Record<string, unknown> = { ...rest };
    if (reply.error !== null && reply.error !== undefined) meta.error = reply.error;

    const lines = [commandSummary(tool, host, reply.data, reply.error), escapeControl(JSON.stringify(meta))];
    // Raw text follows; it is untrusted and can imitate a section label.
    for (const [label, text] of [["stdout", stdout], ["stderr", stderr]] as const) {
      if (text === "") continue;
      const safe = escapeControl(text);
      lines.push(`${label}:`, safe.endsWith("\n") ? safe.slice(0, -1) : safe);
    }
    return { content: [{ type: "text", text: lines.join("\n") }, ...event.content.slice(1)] };
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// Extension entry point
// ---------------------------------------------------------------------------

export default function estusApprovalGuard(pi: ExtensionAPI): void {
  const maybeSetLabel: unknown = Reflect.get(pi, "setLabel");
  if (typeof maybeSetLabel === "function") {
    maybeSetLabel.call(pi, "Estus approval guard");
  }
  const settings = resolveSettings(process.env, {
    bin: BAKED_ESTUS_BIN,
    config: BAKED_ESTUS_CONFIG,
    server: BAKED_SERVER_NAME,
  });
  const guard = createGuard({
    serverName: settings.server,
    siblingServers: settings.siblings,
    runCanI: (tool, host) => spawnCanI(settings, tool, host),
    statConfig: () => statConfigTree(settings.config),
  });
  pi.on("tool_call", (event, ctx) => guard(event as ToolCallEvent, ctx as unknown as GuardContext));
  pi.on("tool_result", (event) => formatCommandResult(settings.server, event as unknown as ToolResultEvent));
}
