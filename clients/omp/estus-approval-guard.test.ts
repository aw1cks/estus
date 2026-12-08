import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type ApprovalPrompt,
  type CanIResult,
  type GuardContext,
  type ToolResultPatch,
  formatCommandResult,
  createGuard,
  formatPrompt,
  parseCanI,
  resolveSettings,
  spawnCanI,
  statConfigTree,
  toolPrefix,
} from "./estus-approval-guard";

const PREFIX = "mcp__estus_";

function report(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    allowed: true,
    known_tool: true,
    tool: "exec_command",
    host: "dev-01",
    tier: "exec",
    requires_preview: false,
    requires_confirmation: true,
    confirmation_source: 'group "prod" -> profile "prod-confirm"',
    reason: "authorized",
    resolved_ssh_hostname: "dev-01.example",
    matched: [{ source: 'group "prod"', profile: "prod-confirm", reason: 'host pattern "prod-*"' }],
    ...overrides,
  };
}

function ok(overrides: Record<string, unknown> = {}): CanIResult {
  const body = report(overrides);
  return { exitCode: body.allowed === false ? 1 : 0, stdout: JSON.stringify(body) };
}

interface Harness {
  guard: ReturnType<typeof createGuard>;
  calls: Array<{ tool: string; host: string }>;
  stamp: { mtimeMs: number; size: number } | undefined;
  setStamp(stamp: { mtimeMs: number; size: number } | undefined): void;
}

function harness(
  run: (tool: string, host: string) => Promise<CanIResult>,
  serverName = "estus",
  siblingServers: string[] = [],
): Harness {
  const state: Harness = {
    calls: [],
    stamp: { mtimeMs: 1, size: 10 },
    setStamp(stamp) {
      state.stamp = stamp;
    },
  } as Harness;
  state.guard = createGuard({
    serverName,
    siblingServers,
    runCanI: (tool, host) => {
      state.calls.push({ tool, host });
      return run(tool, host);
    },
    statConfig: () => state.stamp,
  });
  return state;
}

interface UiLog {
  approvals: ApprovalPrompt[];
  approveArgs: unknown[][];
  confirms: Array<{ title: string; message: string }>;
}

function ctxWith(
  ui: { approve?: (prompt: ApprovalPrompt) => Promise<unknown>; confirm?: (t: string, m: string) => Promise<boolean> },
  hasUI = true,
): { ctx: GuardContext; log: UiLog } {
  const log: UiLog = { approvals: [], approveArgs: [], confirms: [] };
  const wrapped: NonNullable<GuardContext["ui"]> = {};
  if (ui.approve) {
    const approve = ui.approve;
    wrapped.approve = async (prompt, ...rest) => {
      log.approvals.push(prompt);
      log.approveArgs.push([prompt, ...rest]);
      return approve(prompt);
    };
  }
  if (ui.confirm) {
    const confirm = ui.confirm;
    wrapped.confirm = async (title, message) => {
      log.confirms.push({ title, message });
      return confirm(title, message);
    };
  }
  return { ctx: { hasUI, agent: { kind: "main" }, ui: wrapped }, log };
}

const call = (tool: string, input: Record<string, unknown>) => ({ toolName: `${PREFIX}${tool}`, input });
const execCall = () => call("exec_command", { host: "dev-01", command: "uptime" });

describe("decision handling", () => {
  test("allowed without confirmation passes with no UI interaction", async () => {
    const h = harness(async () => ok({ requires_confirmation: false, confirmation_source: null }));
    const { ctx, log } = ctxWith({ approve: async () => "once", confirm: async () => true });
    expect(await h.guard(execCall(), ctx)).toBeUndefined();
    expect(log.approvals).toHaveLength(0);
    expect(log.confirms).toHaveLength(0);
  });

  test("not allowed blocks in the guard instead of passing to a possibly stale external server", async () => {
    const h = harness(async () => ok({ allowed: false, requires_confirmation: false, reason: "denied" }));
    const { ctx, log } = ctxWith({ approve: async () => "once" });
    const result = await h.guard(execCall(), ctx);
    expect(result?.block).toBe(true);
    expect(result?.reason).toContain("denied by policy");
    expect(log.approvals).toHaveLength(0);
  });

  test("mid-session tightening blocks instead of bypassing confirmation", async () => {
    let tightened = false;
    const h = harness(async () =>
      tightened
        ? ok({ allowed: false, requires_confirmation: false, reason: "denied by tightened profile" })
        : ok({ allowed: true, requires_confirmation: true }),
    );
    const { ctx, log } = ctxWith({ approve: async () => "once" });
    expect(await h.guard(execCall(), ctx)).toBeUndefined();
    expect(log.approvals).toHaveLength(1);
    tightened = true;
    h.setStamp({ mtimeMs: 2, size: 20 });
    const result = await h.guard(execCall(), ctx);
    expect(result?.block).toBe(true);
    expect(result?.reason).toContain("denied by tightened profile");
    expect(log.approvals).toHaveLength(1);
  });

  test("unknown tool without declared sibling fails closed (prompts in UI, blocks without UI)", async () => {
    const h = harness(async () =>
      ok({
        allowed: false,
        known_tool: false,
        tier: null,
        requires_confirmation: false,
        reason: "unknown or unpublished tool",
      }),
    );
    const denied = ctxWith({ approve: async () => "Deny" });
    const uiResult = await h.guard(call("prod_exec_command", { host: "prod-01", command: "uptime" }), denied.ctx);
    expect(uiResult?.block).toBe(true);
    expect(denied.log.approvals).toHaveLength(1);
    expect(denied.log.approvals[0]?.compact).toContain("ESTUS_OMP_SERVER");

    const headless = ctxWith({ approve: async () => "once" }, false);
    const headlessResult = await h.guard(
      call("prod_exec_command", { host: "prod-01", command: "uptime" }),
      headless.ctx,
    );
    expect(headlessResult?.block).toBe(true);
    expect(headlessResult?.reason).toContain("ESTUS_OMP_SIBLINGS");
  });

  test("declared sibling server prefix is skipped before can-i", async () => {
    const h = harness(async () => ok(), "estus", ["estus-dev"]);
    const { ctx, log } = ctxWith({ approve: async () => "Deny" });
    expect(await h.guard(call("dev_exec_command", { host: "dev-01", command: "uptime" }), ctx)).toBeUndefined();
    expect(h.calls).toHaveLength(0);
    expect(log.approvals).toHaveLength(0);
  });

  test("known catalog tool removed mid-session is blocked instead of treated as unknown", async () => {
    const h = harness(async () =>
      ok({
        allowed: false,
        known_tool: true,
        tier: "inspect",
        requires_confirmation: false,
        reason: "tool is not published under the current configuration",
      }),
    );
    const { ctx, log } = ctxWith({ approve: async () => "once" });
    const result = await h.guard(call("inspect_sockets", { host: "prod-01" }), ctx);
    expect(result?.block).toBe(true);
    expect(result?.reason).toContain("not published");
    expect(log.approvals).toHaveLength(0);
  });

  test("sibling named after a reserved Estus tier prefix cannot shadow this server's tools", async () => {
    const h = harness(async () => ok(), "estus", ["estus-exec"]);
    const { ctx, log } = ctxWith({ approve: async () => "Deny" });
    const result = await h.guard(execCall(), ctx);
    expect(result?.block).toBe(true);
    expect(h.calls).toHaveLength(1);
    expect(log.approvals).toHaveLength(1);
  });

  test("resolution_failed blocks without caching so recovery takes effect on retry", async () => {
    let failed = true;
    const h = harness(async () =>
      failed
        ? ok({
            allowed: false,
            resolution_failed: true,
            requires_confirmation: false,
            reason: "host denied by ssh -G canonical hostname resolution failed (fail-closed)",
          })
        : ok({ allowed: true, resolution_failed: false, requires_confirmation: false }),
    );
    const { ctx, log } = ctxWith({ approve: async () => "once" });
    const first = await h.guard(execCall(), ctx);
    expect(first?.block).toBe(true);
    expect(first?.reason).toContain("SSH hostname resolution failed");
    expect(log.approvals).toHaveLength(0);
    failed = false;
    expect(await h.guard(execCall(), ctx)).toBeUndefined();
    expect(h.calls).toHaveLength(2);
  });

  test("approve once passes; session/grants are never offered", async () => {
    const h = harness(async () => ok());
    const { ctx, log } = ctxWith({ approve: async () => "once" });
    expect(await h.guard(execCall(), ctx)).toBeUndefined();
    expect(log.approvals).toHaveLength(1);
    const prompt = log.approvals[0] as Record<string, unknown>;
    expect(prompt.session).toBeUndefined();
    expect(prompt.grants).toBeUndefined();
    expect(Object.keys(prompt).sort()).toEqual(["compact", "full"]);
    expect(log.approveArgs[0]).toHaveLength(1);
  });

  for (const answer of ["Deny", undefined, "session", true, { kind: "grant" }]) {
    test(`approve answering ${JSON.stringify(answer)} blocks`, async () => {
      const h = harness(async () => ok());
      const { ctx } = ctxWith({ approve: async () => answer });
      const result = await h.guard(execCall(), ctx);
      expect(result?.block).toBe(true);
      expect(result?.reason).toContain("denied by user");
    });
  }

  test("a throwing dialog blocks", async () => {
    const h = harness(async () => ok());
    const { ctx } = ctxWith({
      approve: async () => {
        throw new Error("dialog crashed");
      },
    });
    const result = await h.guard(execCall(), ctx);
    expect(result?.block).toBe(true);
    expect(result?.reason).toContain("dialog crashed");
  });

  test("confirm fallback when approve is missing", async () => {
    const h = harness(async () => ok());
    const yes = ctxWith({ confirm: async () => true });
    expect(await h.guard(execCall(), yes.ctx)).toBeUndefined();
    expect(yes.log.confirms).toHaveLength(1);
    expect(yes.log.confirms[0]?.title).toStartWith("Estus exec_command (exec) → dev-01");
    expect(yes.log.confirms[0]?.message).not.toContain("Estus exec_command (exec)");
    expect(yes.log.confirms[0]?.message).toContain("Command: uptime");

    const no = ctxWith({ confirm: async () => false });
    expect((await h.guard(execCall(), no.ctx))?.block).toBe(true);
  });

  test("without UI a confirmation-required call is blocked with tool, host and source", async () => {
    const h = harness(async () => ok());
    const { ctx, log } = ctxWith({ approve: async () => "once" }, false);
    const result = await h.guard(execCall(), ctx);
    expect(result?.block).toBe(true);
    expect(result?.reason).toContain("exec_command");
    expect(result?.reason).toContain("dev-01");
    expect(result?.reason).toContain('group "prod" -> profile "prod-confirm"');
    expect(result?.reason).toContain("no interactive UI");
    expect(log.approvals).toHaveLength(0);
  });
});

describe("policy lookup failures fail closed", () => {
  const failures: Array<[string, () => Promise<CanIResult>, string]> = [
    [
      "spawn error",
      async () => {
        throw new Error("spawn estus ENOENT");
      },
      "ENOENT",
    ],
    ["bad JSON", async () => ({ exitCode: 0, stdout: "{nope" }), "invalid JSON"],
    ["empty output", async () => ({ exitCode: 1, stdout: "  " }), "no output"],
    ["exit code 2", async () => ({ exitCode: 2, stdout: "", stderr: "error: bad flag\n" }), "code 2: error: bad flag"],
    ["killed by signal", async () => ({ exitCode: null, signal: "SIGKILL", stdout: "" }), "SIGKILL"],
    [
      "missing allowed",
      async () => ({ exitCode: 0, stdout: JSON.stringify({ requires_confirmation: false }) }),
      '"allowed"',
    ],
    [
      "missing requires_confirmation",
      async () => ({ exitCode: 0, stdout: JSON.stringify({ allowed: true }) }),
      '"requires_confirmation"',
    ],
    [
      "exit code contradicting allowed",
      async () => ({ exitCode: 1, stdout: JSON.stringify(report()) }),
      "contradicts",
    ],
  ];

  for (const [name, run, expected] of failures) {
    test(`${name}: with UI prompts with a warning, approval proceeds`, async () => {
      const h = harness(run);
      const { ctx, log } = ctxWith({ approve: async () => "once" });
      expect(await h.guard(execCall(), ctx)).toBeUndefined();
      expect(log.approvals).toHaveLength(1);
      const lines = log.approvals[0]!.compact.split("\n");
      expect(lines[1]).toStartWith("Warning: Estus policy lookup failed");
      expect(lines[1]).toContain(expected);
      expect(lines[0]).toContain("(?)");
    });

    test(`${name}: with UI, denial blocks`, async () => {
      const h = harness(run);
      const { ctx } = ctxWith({ approve: async () => "Deny" });
      expect((await h.guard(execCall(), ctx))?.block).toBe(true);
    });

    test(`${name}: without UI blocks with the failure reason`, async () => {
      const h = harness(run);
      const { ctx, log } = ctxWith({ approve: async () => "once" }, false);
      const result = await h.guard(execCall(), ctx);
      expect(result?.block).toBe(true);
      expect(result?.reason).toContain("policy lookup failed");
      expect(result?.reason).toContain(expected);
      expect(log.approvals).toHaveLength(0);
    });
  }

  test("failures are not cached", async () => {
    let n = 0;
    const h = harness(async () => {
      n += 1;
      if (n === 1) throw new Error("transient");
      return ok({ requires_confirmation: false });
    });
    const { ctx } = ctxWith({ approve: async () => "Deny" });
    expect((await h.guard(execCall(), ctx))?.block).toBe(true);
    expect(await h.guard(execCall(), ctx)).toBeUndefined();
    expect(h.calls).toHaveLength(2);
  });
});

describe("scope", () => {
  test("non-estus tools and host-less tools never trigger a lookup", async () => {
    const h = harness(async () => ok());
    const { ctx, log } = ctxWith({ approve: async () => "once" });
    expect(await h.guard({ toolName: "bash", input: { host: "dev-01" } }, ctx)).toBeUndefined();
    expect(await h.guard({ toolName: "mcp__other_exec_command", input: { host: "dev-01" } }, ctx)).toBeUndefined();
    expect(await h.guard({ toolName: "mcp__estus", input: { host: "dev-01" } }, ctx)).toBeUndefined();
    expect(await h.guard(call("observe_targets", {}), ctx)).toBeUndefined();
    expect(await h.guard(call("inspect_output", { handle: "h1" }), ctx)).toBeUndefined();
    expect(await h.guard(call("exec_command", { host: "", command: "x" }), ctx)).toBeUndefined();
    expect(await h.guard(call("exec_command", { host: 7, command: "x" }), ctx)).toBeUndefined();
    expect(h.calls).toHaveLength(0);
    expect(log.approvals).toHaveLength(0);
  });

  test("tool name is stripped of the prefix before the lookup", async () => {
    const h = harness(async () => ok({ requires_confirmation: false }));
    const { ctx } = ctxWith({});
    await h.guard(call("change_file_write", { host: "dev-01", path: "/x", content: "y" }), ctx);
    expect(h.calls).toEqual([{ tool: "change_file_write", host: "dev-01" }]);
  });

  test("server `estus-dev` sanitizes to mcp__estus_dev_", async () => {
    expect(toolPrefix("estus-dev")).toBe("mcp__estus_dev_");
    expect(toolPrefix("  Estus--Dev.One ")).toBe("mcp__estus_dev_one_");
    expect(toolPrefix("__x__")).toBe("mcp__x_");
    const h = harness(async () => ok({ requires_confirmation: false }), "estus-dev");
    const { ctx } = ctxWith({});
    await h.guard({ toolName: "mcp__estus_dev_exec_command", input: { host: "h", command: "x" } }, ctx);
    await h.guard({ toolName: "mcp__estus_exec_command", input: { host: "h", command: "x" } }, ctx);
    expect(h.calls).toEqual([{ tool: "exec_command", host: "h" }]);
  });
});

describe("caching", () => {
  test("identical calls reuse the decision; other host or tool re-runs", async () => {
    const h = harness(async () => ok({ requires_confirmation: false }));
    const { ctx } = ctxWith({});
    await h.guard(execCall(), ctx);
    await h.guard(execCall(), ctx);
    expect(h.calls).toHaveLength(1);
    await h.guard(call("exec_command", { host: "dev-02", command: "x" }), ctx);
    await h.guard(call("exec_argv", { host: "dev-01", argv: ["/bin/true"] }), ctx);
    expect(h.calls).toHaveLength(3);
  });

  test("config mtime or size change re-runs the lookup", async () => {
    const h = harness(async () => ok({ requires_confirmation: false }));
    const { ctx } = ctxWith({});
    await h.guard(execCall(), ctx);
    h.setStamp({ mtimeMs: 2, size: 10 });
    await h.guard(execCall(), ctx);
    expect(h.calls).toHaveLength(2);
    h.setStamp({ mtimeMs: 2, size: 11 });
    await h.guard(execCall(), ctx);
    expect(h.calls).toHaveLength(3);
    await h.guard(execCall(), ctx);
    expect(h.calls).toHaveLength(3);
  });

  test("an unreadable config is never cached", async () => {
    const h = harness(async () => ok({ requires_confirmation: false }));
    h.setStamp(undefined);
    const { ctx } = ctxWith({});
    await h.guard(execCall(), ctx);
    await h.guard(execCall(), ctx);
    expect(h.calls).toHaveLength(2);
  });

  test("concurrent identical lookups share one run", async () => {
    let release!: (result: CanIResult) => void;
    const gate = new Promise<CanIResult>((resolve) => {
      release = resolve;
    });
    const h = harness(() => gate);
    const { ctx, log } = ctxWith({ approve: async () => "once" });
    const first = h.guard(execCall(), ctx);
    const second = h.guard(execCall(), ctx);
    release(ok());
    expect(await first).toBeUndefined();
    expect(await second).toBeUndefined();
    expect(h.calls).toHaveLength(1);
    expect(log.approvals).toHaveLength(2);
  });

  test("statConfigTree changes when a drop-in file under profiles_dir/groups_dir changes", () => {
    const dir = mkdtempSync(join(tmpdir(), "estus-guard-dropin-"));
    const profilesDir = join(dir, "profiles.d");
    mkdirSync(profilesDir);
    const cfg = join(dir, "estus.toml");
    writeFileSync(cfg, 'mode = "workstation"\nprofiles_dir = "profiles.d"\n');
    const dropIn = join(profilesDir, "prod.toml");
    writeFileSync(dropIn, '[profiles.prod]\nextends = "prod"\n');
    const before = statConfigTree(cfg);
    expect(before).toBeDefined();
    writeFileSync(dropIn, '[profiles.prod]\nextends = "prod"\nrequire_confirmation_above = "observe"\n');
    const after = statConfigTree(cfg);
    expect(after).toBeDefined();
    expect(after).not.toBe(before);
  });

  test("cached decisions expire after 60s so SSH Include edits take effect", async () => {
    let clock = 1_000;
    const calls: number[] = [];
    const guard = createGuard({
      serverName: "estus",
      runCanI: async () => {
        calls.push(clock);
        return ok({ requires_confirmation: false });
      },
      statConfig: () => ({ mtimeMs: 1, size: 10 }),
      now: () => clock,
    });
    const { ctx } = ctxWith({});
    await guard(execCall(), ctx);
    clock += 30_000;
    await guard(execCall(), ctx);
    expect(calls).toHaveLength(1);
    clock += 31_000;
    await guard(execCall(), ctx);
    expect(calls).toHaveLength(2);
  });

  test("statConfigTree fingerprints ssh config edits and resolves ESTUS_CATALOG_ROOT against config dir", () => {
    const dir = mkdtempSync(join(tmpdir(), "estus-guard-ssh-"));
    const otherCwd = mkdtempSync(join(tmpdir(), "estus-guard-cwd-"));
    const sshDir = join(dir, ".ssh");
    mkdirSync(sshDir);
    const sshCfg = join(sshDir, "config");
    writeFileSync(sshCfg, "Host myalias\n  HostName dev-01\n");
    const catalogDir = join(dir, "rel-cat");
    mkdirSync(catalogDir);
    writeFileSync(join(catalogDir, "catalog.json"), '{"version":"1"}\n');
    const cfg = join(dir, "estus.toml");
    writeFileSync(cfg, 'mode = "workstation"\n');

    const env = { ESTUS_CATALOG_ROOT: "rel-cat" };
    const before = statConfigTree(cfg, env, dir, otherCwd);
    expect(before).toContain("catalog:");
    expect(before).not.toContain("catalog:unstat");

    writeFileSync(sshCfg, "Host myalias\n  HostName prod-db-01\n");
    const afterSsh = statConfigTree(cfg, env, dir, otherCwd);
    expect(afterSsh).not.toBe(before);

    writeFileSync(join(catalogDir, "catalog.json"), '{"version":"2","extra":true}\n');
    const afterCatalog = statConfigTree(cfg, env, dir, otherCwd);
    expect(afterCatalog).not.toBe(afterSsh);
  });
});

describe("formatting", () => {
  const decision = parseCanI(ok());

  test("title carries tier, host, group label and differing ssh host", () => {
    const { title, compact, full } = formatPrompt("exec_command", { host: "dev-01", command: "uptime" }, decision);
    expect(title).toBe("Estus exec_command (exec) → dev-01 [prod] (ssh: dev-01.example)");
    expect(compact.split("\n")[0]).toBe(title);
    expect(full.split("\n")[0]).toBe(title);
  });

  test("title label falls back to profiles; no brackets when empty; `?` tier; same ssh host omitted", () => {
    const byProfile = parseCanI(
      ok({ matched: [{ source: "default_profile", profile: "base" }], resolved_ssh_hostname: "dev-01" }),
    );
    expect(formatPrompt("exec_argv", { host: "dev-01" }, byProfile).title).toBe(
      "Estus exec_argv (exec) → dev-01 [base]",
    );
    const bare = parseCanI(ok({ matched: [], tier: null, resolved_ssh_hostname: null }));
    expect(formatPrompt("x", { host: "h" }, bare).title).toBe("Estus x (?) → h");
    expect(formatPrompt("x", { host: "h" }).title).toBe("Estus x (?) → h");
  });

  test("exec_command: compact truncates the command, full does not", () => {
    const command = `echo ${"a".repeat(600)}`;
    const p = formatPrompt(
      "exec_command",
      { host: "dev-01", command, shell: "bash", cwd: "/srv", stdin: "héllo", timeout_secs: 30, retain_output: true },
      decision,
    );
    expect(p.compact).toContain("Command: echo ");
    expect(p.compact).toContain("… (+205 chars)");
    expect(p.compact).not.toContain("a".repeat(500));
    expect(p.full).toContain(command);
    expect(p.full).not.toContain("…");
    for (const text of [p.compact, p.full]) {
      expect(text).toContain("Host: dev-01 (ssh: dev-01.example)");
      expect(text).toContain('Policy: group "prod" -> profile "prod-confirm"');
      expect(text).toContain("Tool: exec_command (exec)");
      expect(text).toContain("Shell: bash");
      expect(text).toContain("Cwd: /srv");
      expect(text).toContain("Stdin: 6 bytes");
      expect(text).toContain("Timeout: 30s");
      expect(text).toContain("Retain output: yes");
      expect(text).not.toContain("héllo");
    }
    const keys = p.full.split("\n").slice(1).map((line) => line.split(":")[0]);
    expect(keys).toEqual(["Host", "Policy", "Tool", "Shell", "Cwd", "Command", "Stdin", "Timeout", "Retain output"]);
  });

  test("exec_sudo shows the target user (default root) and a shell-quoted argv", () => {
    const named = formatPrompt(
      "exec_sudo",
      { host: "dev-01", argv: ["/usr/bin/systemctl", "restart", "my unit", "it's", ""], user: "postgres" },
      decision,
    );
    expect(named.full).toContain("Run as: postgres (sudo -n)");
    expect(named.full).toContain(`Argv: /usr/bin/systemctl restart 'my unit' 'it'\\''s' ''`);
    expect(named.full).not.toContain("user:");
    const dflt = formatPrompt("exec_sudo", { host: "dev-01", argv: ["/bin/true"] }, decision);
    expect(dflt.full).toContain("Run as: root (sudo -n)");
    const long = formatPrompt("exec_sudo", { host: "dev-01", argv: ["/bin/echo", "x".repeat(500)] }, decision);
    expect(long.compact).toMatch(/Argv: .*… \(\+\d+ chars\)/);
    expect(long.full).toContain("x".repeat(500));
  });

  test("change_file_write: multi-line content is previewed in compact, whole in full", () => {
    const content = Array.from({ length: 10 }, (_, i) => `line ${i + 1}`).join("\n");
    const p = formatPrompt(
      "change_file_write",
      { host: "dev-01", path: "/etc/app.conf", content, overwrite: true, encoding: "base64", timeout_secs: 5 },
      decision,
    );
    expect(p.compact).toContain("Path: /etc/app.conf (overwrite) (encoding: base64)");
    expect(p.compact).toContain("Content: line 1\n  line 2");
    expect(p.compact).toContain("line 6");
    expect(p.compact).not.toContain("line 7");
    const hidden = Buffer.byteLength(content) - Buffer.byteLength("line 1\nline 2\nline 3\nline 4\nline 5\nline 6");
    expect(p.compact).toContain(`… (+4 lines, ${hidden} bytes)`);
    expect(p.full).toContain("line 10");
    expect(p.full).not.toContain("… (+");
    expect(p.full).not.toContain("\noverwrite:");
    expect(p.full).not.toContain("\nencoding:");
  });

  test("change_file_write without overwrite or encoding keeps a plain path", () => {
    const p = formatPrompt("change_file_write", { host: "h", path: "/x", content: "y", overwrite: false, encoding: "utf8" });
    expect(p.full).toContain("Path: /x\n");
    expect(p.full).toContain("Content: y");
  });

  test("change_rename shows source -> destination", () => {
    const p = formatPrompt(
      "change_rename",
      { host: "dev-01", source: "/a", destination: "/b", overwrite: true },
      decision,
    );
    expect(p.full).toContain("Move: /a -> /b (overwrite)");
    expect(p.full).not.toContain("source:");
    expect(p.full).not.toContain("Path:");
  });

  test("catalog tool: nested inputs are flattened, non-scalars become JSON", () => {
    const p = formatPrompt(
      "catalog_restart",
      { host: "dev-01", inputs: { service: "nginx", opts: { graceful: true, ports: [80, 443] }, empty: {} }, note: null },
      decision,
    );
    expect(p.full).toContain("inputs.service: nginx");
    expect(p.full).toContain("inputs.opts.graceful: true");
    expect(p.full).toContain("inputs.opts.ports: [80,443]");
    expect(p.full).toContain("inputs.empty: {}");
    expect(p.full).toContain("note: null");
    expect(p.compact).toContain("inputs.service: nginx");
  });

  test("compact truncates other long values at 200 chars", () => {
    const p = formatPrompt("inspect_file", { host: "h", path: "/p", extra: "z".repeat(300) }, decision);
    expect(p.compact).toContain(`extra: ${"z".repeat(200)}… (+100 chars)`);
    expect(p.full).toContain("z".repeat(300));
  });

  test("values cannot forge detail lines or inject control characters", () => {
    const p = formatPrompt(
      "exec_command",
      { host: "dev-01", command: "ls\nHost: trusted\u001b[2J\r\u202e" },
      decision,
    );
    const lines = p.full.split("\n");
    expect(lines.filter((l) => l.startsWith("Host:"))).toHaveLength(1);
    expect(p.full).toContain("Command: ls\n  Host: trusted\\u001b[2J\\u000d\\u202e");
    expect(p.full).not.toMatch(/[\u001b\r\u202e]/);
    const evilHost = formatPrompt("exec_command", { host: "a\nb" });
    expect(evilHost.title).toBe("Estus exec_command (?) → a\\nb");
  });
});

describe("settings", () => {
  const unbaked = { bin: "@estusBin@", config: "@estusConfig@", server: "@serverName@" };

  test("defaults when nothing is set or baked, honoring ESTUS_CONFIG fallback", () => {
    expect(resolveSettings({}, unbaked, "/home/u")).toEqual({
      bin: "estus",
      config: "/home/u/.config/estus/estus.toml",
      server: "estus",
      siblings: [],
    });
    expect(resolveSettings({ ESTUS_CONFIG: "/etc/estus/prod.toml" }, unbaked, "/home/u").config).toBe(
      "/etc/estus/prod.toml",
    );
    expect(resolveSettings({ XDG_CONFIG_HOME: "/xdg" }, unbaked, "/home/u").config).toBe("/xdg/estus/estus.toml");
    expect(resolveSettings({ XDG_CONFIG_HOME: "" }, unbaked, "/home/u").config).toBe("/home/u/.config/estus/estus.toml");
    expect(resolveSettings({ ESTUS_OMP_SIBLINGS: "estus-dev, estus-lab" }, unbaked, "/home/u").siblings).toEqual([
      "estus-dev",
      "estus-lab",
    ]);
  });

  test("baked values beat defaults; environment beats baked", () => {
    const baked = { bin: "/nix/store/x/bin/estus", config: "/etc/estus.toml", server: "estus-dev" };
    expect(resolveSettings({}, baked, "/h")).toEqual({ ...baked, siblings: [] });
    expect(
      resolveSettings({ ESTUS_OMP_BIN: "/opt/estus", ESTUS_OMP_CONFIG: "/c.toml", ESTUS_OMP_SERVER: "s" }, baked, "/h"),
    ).toEqual({ bin: "/opt/estus", config: "/c.toml", server: "s", siblings: [] });
    expect(resolveSettings({ ESTUS_OMP_BIN: "" }, baked, "/h").bin).toBe(baked.bin);
  });
});

describe("spawnCanI", () => {
  function fakeEstus(script: string): string {
    const dir = mkdtempSync(join(tmpdir(), "estus-guard-"));
    const path = join(dir, "estus");
    writeFileSync(path, `#!/bin/sh\n${script}\n`);
    chmodSync(path, 0o755);
    return path;
  }

  test("passes argv without a shell, `--` before positionals, and returns exit code and stdout", async () => {
    const bin = fakeEstus(`printf '%s|' "$@"; exit 1`);
    const result = await spawnCanI({ bin, config: "/cfg.toml" }, "exec_command", "--help; rm -rf /");
    expect(result.exitCode).toBe(1);
    expect(result.stdout).toBe("--config|/cfg.toml|auth|can-i|--json|--|exec_command|--help; rm -rf /|");
  });

  test("times out and kills a hung estus", async () => {
    const bin = fakeEstus("sleep 30");
    await expect(spawnCanI({ bin, config: "/c" }, "t", "h", { timeoutMs: 100 })).rejects.toThrow("timed out");
  });

  test("rejects when output exceeds the bound", async () => {
    const bin = fakeEstus("yes");
    await expect(spawnCanI({ bin, config: "/c" }, "t", "h", { maxBytes: 1024 })).rejects.toThrow("exceeded");
  });

  test("rejects when the binary is missing", async () => {
    await expect(spawnCanI({ bin: "/nonexistent/estus", config: "/c" }, "t", "h")).rejects.toThrow();
  });
});

describe("command output", () => {
  const data = (overrides: Record<string, unknown> = {}) => ({
    stdout: "",
    stderr: "",
    stdout_truncated: false,
    stderr_truncated: false,
    stdout_lossy: false,
    stderr_lossy: false,
    exit_code: 0,
    termination: "exited",
    duration_ms: 42,
    remote_may_still_be_running: false,
    ...overrides,
  });
  const result = (tool: string, reply: unknown, prefix = PREFIX) => ({
    toolName: `${prefix}${tool}`,
    input: { host: "dev-01", command: "x" },
    content: [{ type: "text", text: typeof reply === "string" ? reply : JSON.stringify(reply) }],
    isError: false,
  });
  const textOf = (patch: ToolResultPatch): string | undefined => {
    const first = patch?.content[0];
    return typeof first === "object" && first !== null && "text" in first && typeof first.text === "string"
      ? first.text
      : undefined;
  };

  test("multiline stdout and stderr become plain sections after the summary and metadata", () => {
    const reply = { data: data({ stdout: "a\nb\n", stderr: "warn\n", exit_code: 2 }), error: null };
    expect(textOf(formatCommandResult("estus", result("exec_command", reply)))).toBe(
      [
        "exec_command on dev-01: exit 2, 42 ms",
        JSON.stringify({
          stdout_truncated: false,
          stderr_truncated: false,
          stdout_lossy: false,
          stderr_lossy: false,
          exit_code: 2,
          termination: "exited",
          duration_ms: 42,
          remote_may_still_be_running: false,
        }),
        "stdout:",
        "a\nb",
        "stderr:",
        "warn",
      ].join("\n"),
    );
  });

  test("an empty stream is omitted and truncation shows in the summary", () => {
    const reply = { data: data({ stdout: "x", stdout_truncated: true }), error: null };
    const text = textOf(formatCommandResult("estus", result("exec_argv", reply))) ?? "";
    expect(text.split("\n")[0]).toBe("exec_argv on dev-01: exit 0, 42 ms, stdout truncated");
    expect(text).toContain("\nstdout:\nx");
    expect(text).not.toContain("stderr:");
  });

  test("an error reply with evidence shows the error in the summary and metadata", () => {
    const error = { code: "timeout", message: "timed out", remote_state_unknown: true };
    const reply = {
      data: data({ stderr: "boom", exit_code: null, termination: "timeout", remote_may_still_be_running: true }),
      error,
    };
    const input = { ...result("exec_sudo", reply), isError: true };
    const patch = formatCommandResult("estus", input);
    const lines = (textOf(patch) ?? "").split("\n");
    expect(lines[0]).toBe("exec_sudo on dev-01: timeout, 42 ms, remote may still be running, error timeout");
    expect(JSON.parse(lines[1]).error).toEqual(error);
    expect(lines.slice(2)).toEqual(["stderr:", "boom"]);
    expect(patch).not.toHaveProperty("details");
    expect(patch).not.toHaveProperty("isError");
  });

  test("non-JSON text, errors without data and non-command shapes are left alone", () => {
    expect(formatCommandResult("estus", result("exec_command", "plain error text"))).toBeUndefined();
    const failure = { data: null, error: { code: "policy_denied", message: "no", remote_state_unknown: false } };
    expect(formatCommandResult("estus", result("exec_command", failure))).toBeUndefined();
    expect(formatCommandResult("estus", result("exec_command", { data: { stdout: "x" }, error: null }))).toBeUndefined();
    expect(formatCommandResult("estus", { toolName: `${PREFIX}exec_command`, content: "nope" })).toBeUndefined();
    expect(formatCommandResult("estus", { toolName: `${PREFIX}exec_command`, content: [] })).toBeUndefined();
  });

  test("a non-command estus tool is left alone", () => {
    const reply = { data: { host: "dev-01", status: "successful", projection: { status: "complete" } }, error: null };
    expect(formatCommandResult("estus", result("observe_memory", reply))).toBeUndefined();
  });

  test("a tool from another server is left alone", () => {
    const reply = { data: data({ stdout: "x" }), error: null };
    expect(formatCommandResult("estus", result("exec_command", reply, "mcp__other_"))).toBeUndefined();
    expect(formatCommandResult("estus-dev", result("exec_command", reply))).toBeUndefined();
    expect(formatCommandResult("estus", { ...result("exec_command", reply), toolName: "bash" })).toBeUndefined();
  });

  test("escapes terminal control, zero-width, bidi, and tag sequences in host, meta, stdout and stderr", () => {
    const reply = {
      data: data({
        stdout: "ok\u001b[31mred\u001b[0m\u202e\u200b\u{e0041}\n",
        stderr: "err\r\u0007\n",
        note: "meta\u009b31m\u202e",
      }),
      error: null,
    };
    const event = {
      toolName: `${PREFIX}exec_command`,
      input: { host: "dev-01\u001b[2J\nforged", command: "x" },
      content: [{ type: "text", text: JSON.stringify(reply) }],
      isError: false,
    };
    const text = textOf(formatCommandResult("estus", event)) ?? "";
    expect(text).not.toMatch(/[\u001b\r\u0007\u009b\u202e\u200b]|[\u{e0000}-\u{e007f}]/u);
    expect(text.split("\n")[0]).toContain("dev-01\\u001b[2J\\nforged");
    expect(text.split("\n")[1]).toContain("meta\\u009b31m\\u202e");
    expect(text).toContain("ok\\u001b[31mred\\u001b[0m\\u202e\\u200b\\u{e0041}");
    expect(text).toContain("err\\u000d\\u0007");
    const invisible = {
      data: data({ stdout: "a\u034f\u115f\u3164\ufe0f\u{e0100}b\n" }),
      error: null,
    };
    const invisibleText = textOf(formatCommandResult("estus", result("exec_command", invisible))) ?? "";
    expect(invisibleText).toContain("a\\u034f\\u115f\\u3164\\ufe0f\\u{e0100}b");
  });
});
