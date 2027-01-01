const plugin = require("@opencode/plugin");
const ui = require("@opencode/ui");

// Workspace Security — report-only security posture for the current workspace.
//
// The window half only renders and collects clicks. Tool detection, verified
// downloads and scans are performed by ../scripts/workspace-security.mjs, which
// wraps three pinned single-binary scanners:
//   foxguard      code (SAST), offline
//   gitleaks      secrets, offline and always redacted
//   osv-scanner   dependency advisories, online lookup of package names/versions
//
// Nothing is downloaded during a scan, nothing is installed without an explicit
// confirmation, and no scan starts when the panel opens.

const helperSource = require("./helper-source.js");
let helperPacked = "";
try {
  helperPacked = require("./helper-packed.js");
} catch (_e) {
  helperPacked = "";
}
// Writes the packed helper with Node directly. Used when the runtime's data-file
// API refuses the write (for example when the plugin-data quota is exceeded by
// the installed scanner binaries). The gzip+base64 payload is passed as an
// argument rather than an environment variable so it never hits Windows' 32 KiB
// environment block limit.
const HELPER_WRITE_BOOTSTRAP = "const fs=require('fs'),p=require('path'),z=require('zlib');const f=process.argv[1];fs.mkdirSync(p.dirname(f),{recursive:true});fs.writeFileSync(f,z.gunzipSync(Buffer.from(process.argv[2]||'','base64')));";
const NODE_CANDIDATES = ["node", "C:\\Program Files\\nodejs\\node.exe"];
const HELPER_DIR = "workspace-security-helper-0.1.0";
const TOOL_IDS = ["foxguard", "gitleaks", "osv-scanner"];
const PAGE = 25;
const SUGGESTION_PAGE = 10;
const TABS = ["overview", "code", "secrets", "dependencies", "suggestions", "tools"];
const TAB_CATEGORY = { code: "sast", secrets: "secret", dependencies: "dependency" };
const CATEGORY_TAB = { sast: "code", secret: "secrets", dependency: "dependencies" };
const CATEGORY_TOOL = { sast: "foxguard", secret: "gitleaks", dependency: "osv-scanner" };

const CATEGORY_TAG = { sast: "SAST", secret: "SECRET", dependency: "DEP" };
const CATEGORY_RANK = { secret: 0, sast: 1, dependency: 2 };
const SEVERITIES = ["critical", "high", "medium", "low", "unknown"];
const SEVERITY_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unrated" };
const SEVERITY_WORD = { critical: "critical", high: "high", medium: "medium", low: "low", unknown: "unrated" };
const SEVERITY_TONE = { critical: "danger", high: "danger", medium: "warning", low: "neutral", unknown: "accent" };
const SEVERITY_COLOR = { critical: "status-danger", high: "status-danger", medium: "status-warning", low: "status-info", unknown: "text-weaker" };

const TOOL_BLURB = {
  foxguard: "Static analysis for injection, unsafe API use and risky patterns in source files. Runs offline and only reads the workspace.",
  gitleaks: "Finds exposed credentials in the working tree. Matches are redacted by the scanner and stripped again before results reach this panel.",
  "osv-scanner": "Checks lockfiles against known vulnerability advisories. Sends package names and versions to api.osv.dev, never source code.",
};

module.exports = plugin.defineWindow((ctx) => {
  const Layout = ctx.GetService("Layout");
  const I18n = ctx.GetService("I18n");
  const Sessions = ctx.GetService("Sessions");
  const Process = ctx.GetService("Process");
  const App = ctx.GetService("App");
  let Composer = null;
  try {
    Composer = ctx.GetService("Composer");
  } catch (_e) {
    // optional fallback for the workspace folder
  }

  // ---------- helper process ----------
  let helperReady;
  let preferNodeOnce = false;
  let helperDiag = { state: "unknown", path: "", error: "" };
  function prepareHelper() {
    const preferNode = preferNodeOnce;
    preferNodeOnce = false;
    if (!helperReady) {
      helperReady = (async () => {
        const dir = HELPER_DIR + "/scripts/";
        const nonce = Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8);
        const reasons = [];
        const tempRoot = String(App.TempDir() || "").replace(/[\\/]+$/, "");
        const dataRoot = typeof App.PluginDataDir === "function" ? String(App.PluginDataDir() || "").replace(/[\\/]+$/, "") : "";
        const tryWrite = async (filename, options, root) => {
          try {
            const result = await App.WriteDataFileAsync(filename, helperSource, options);
            if (result && result.ok) return (result.path ? String(result.path) : root + "/" + filename);
            const detail = result && (result.error || result.message);
            reasons.push(filename + ": " + (detail ? String(detail) : "write was not confirmed"));
          } catch (e) {
            reasons.push(filename + ": " + String((e && e.message) || e));
          }
          return "";
        };
        const tryNodeWrite = async target => {
          if (!helperPacked) {
            reasons.push("node write: packed helper is unavailable");
            return "";
          }
          for (const program of NODE_CANDIDATES) {
            try {
              const res = await Process.RunAsync({
                program,
                args: ["-e", HELPER_WRITE_BOOTSTRAP, target, helperPacked],
                timeout: 30,
              });
              if (res && !res.error && !res.timedOut && (res.code === 0 || res.code === undefined || res.ok === true)) return target;
              const detail = res && (res.error || res.stderr || ("exit " + res.code));
              reasons.push("node write " + target + ": " + String(detail || "no result").trim().slice(0, 160));
            } catch (e) {
              reasons.push("node write " + target + ": " + String((e && e.message) || e));
            }
          }
          return "";
        };
        // Prefer the stable name; a fresh name per activation keeps a helper
        // left by a previous plugin activation from ever blocking a new one.
        let path = "";
        let source = "";
        const got = (kind, found) => { if (found) { path = found; source = kind; } return !!found; };
        const runtimeStable = () => tryWrite(dir + "workspace-security.mjs", { temp: true, createDirs: true }, tempRoot);
        const nodeTemp = () => tempRoot ? tryNodeWrite(tempRoot + "/" + dir + "workspace-security.mjs") : Promise.resolve("");
        const runtimeNonce = () => tryWrite(dir + "workspace-security-" + nonce + ".mjs", { temp: true, createDirs: true }, tempRoot);
        if (preferNode) {
          if (tempRoot) got("node", await nodeTemp());
          if (!path && tempRoot) got("runtime", await runtimeStable());
        } else {
          if (tempRoot) got("runtime", await runtimeStable());
          if (!path && tempRoot) got("node", await nodeTemp());
        }
        if (!path) got("runtime", await runtimeNonce());
        if (!path && dataRoot) got("node", await tryNodeWrite(dataRoot + "/" + dir + "workspace-security.mjs"));
        if (!path && dataRoot) got("runtime", await tryWrite(dir + "workspace-security-" + nonce + ".mjs", { temp: false, createDirs: true }, dataRoot));
        if (!path) throw new Error("Could not prepare the workspace security helper: " + reasons.join("; "));
        helperDiag = { state: source, path, error: "" };
        return path;
      })().catch(error => {
        helperDiag = { state: "error", path: "", error: String((error && error.message) || error) };
        helperReady = undefined;
        throw error;
      });
    }
    return helperReady;
  }

  function parseJson(text) {
    const lines = String(text || "").split(/\r?\n/).map(line => line.trim()).filter(Boolean);
    for (let i = lines.length - 1; i >= 0; i--) {
      if (!lines[i].startsWith("{")) continue;
      try {
        return JSON.parse(lines[i]);
      } catch (_e) {
        // keep looking
      }
    }
    return null;
  }

  async function runCli(args, timeoutSec) {
    const script = await prepareHelper();
    let lastError = "";
    for (const program of NODE_CANDIDATES) {
      let res;
      try {
        res = await Process.RunAsync({ program, args: [script, ...args], timeout: timeoutSec });
      } catch (e) {
        lastError = String((e && e.message) || e);
        continue;
      }
      const data = parseJson(res && res.stdout);
      if (data) return { res, data };
      if (res && res.error) {
        lastError = String(res.error);
        if (/timed?\s*out|timeout/i.test(lastError)) {
          throw new Error("The security helper timed out. Try again or narrow the workspace.");
        }
        continue;
      }
      const detail = String((res && (res.stderr || res.stdout)) || "").trim().slice(0, 240);
      throw new Error(
        "Security helper returned no result" + (detail ? ": " + detail : " (exit " + (res && res.code) + ")")
      );
    }
    throw new Error(
      "Could not start Node.js (" + lastError + "). Check that node is on PATH or installed in C:\\Program Files\\nodejs."
    );
  }

  function dataDir() {
    try {
      const dir = App && typeof App.PluginDataDir === "function" ? App.PluginDataDir() : "";
      if (dir) return String(dir);
    } catch (_e) {
      // fall back to a temp folder
    }
    try {
      return String(App.TempDir()).replace(/[\\/]+$/, "") + "/workspace-security-data";
    } catch (_e) {
      return "";
    }
  }

  function withDataDir(args) {
    const dir = dataDir();
    return dir ? args.concat(["--data-dir", dir]) : args.slice();
  }

  // ---------- workspace root ----------
  function workspaceRoot() {
    let dir = "";
    try {
      const s = Sessions.Routed();
      if (s && s.directory) dir = s.directory;
    } catch (_e) {
      // fall through to the composer
    }
    if (!dir && Composer) {
      try {
        dir = Composer.Directory() || "";
      } catch (_e) {
        // no composer in this screen
      }
    }
    return String(dir || "");
  }

  function normRoot(value) {
    return String(value || "").replace(/\\/g, "/").replace(/\/+$/, "");
  }

  function sameRoot(a, b) {
    const x = normRoot(a);
    const y = normRoot(b);
    if (!x || !y) return x === y;
    return x === y || x.toLowerCase() === y.toLowerCase();
  }

  // ---------- state ----------
  const changed = ctx.CreateSignal();
  let statusRequest = 0;
  let scanRequest = 0;

  function freshState(root, scope) {
    return {
      root: root || "",
      checking: false,
      tools: null,
      toolsPlatform: "",
      toolsError: "",
      scan: null,
      scanning: false,
      scanError: "",
      scope: scope === "full" ? "full" : "local",
      tab: "overview",
      severity: "all",
      expanded: {},
      limit: PAGE,
      suggestionLimit: SUGGESTION_PAGE,
      installing: "",
      installPlan: null,
      installError: "",
      installNote: "",
      sections: { privacy: false, helper: false },
    };
  }

  let state = freshState("", "local");

  function panelVersion() {
    return [
      state.root,
      changed.Version(),
      state.checking ? "c" : "",
      state.tools
        ? state.tools.map(t => t.id + ":" + t.status + ":" + (t.pinned ? "p" : "") + ":" + (t.installedVersion || "")).join(",")
        : "notools",
      state.toolsError ? "te" : "",
      state.scan ? state.scan.scanId : "noscan",
      state.scanning ? "s" : "",
      state.scanError ? "se" : "",
      state.scope,
      state.tab,
      state.severity,
      state.limit,
      state.suggestionLimit,
      Object.keys(state.expanded).filter(k => state.expanded[k]).join(","),
      state.installing,
      state.installPlan ? state.installPlan.toolId : "",
      state.installError ? "ie" : "",
      state.installNote ? "in" : "",
      state.sections.privacy ? "p" : "",
      state.sections.helper ? "h" : "",
      helperDiag.state,
      helperDiag.error ? "hd" : "",
      dataDir(),
    ].join("|");
  }

  function toolName(id) {
    const found = (state.tools || []).find(t => t.id === id);
    if (found) return found.name;
    if (id === "foxguard") return "Foxguard";
    if (id === "gitleaks") return "Gitleaks";
    if (id === "osv-scanner") return "OSV-Scanner";
    return String(id || "");
  }

  function neededFor(scope) {
    return scope === "full" ? TOOL_IDS.slice() : ["foxguard", "gitleaks"];
  }

  function installableTools() {
    return (state.tools || []).filter(t => t.platformSupported && !(t.status === "ready" && t.pinned));
  }

  // ---------- tool status ----------
  async function fetchStatus() {
    const { data } = await runCli(withDataDir(["status"]), 45);
    if (!data || !data.ok) throw new Error((data && data.error) || "Tool status check returned no result.");
    return {
      tools: Array.isArray(data.tools) ? data.tools : [],
      platform: data.platform || "",
    };
  }

  async function loadStatus(root) {
    const request = ++statusRequest;
    state = { ...state, checking: true };
    changed.Fire();
    try {
      const status = await fetchStatus();
      if (request !== statusRequest || !sameRoot(state.root, root)) return;
      state = { ...state, checking: false, tools: status.tools, toolsPlatform: status.platform, toolsError: "" };
    } catch (e) {
      if (request !== statusRequest || !sameRoot(state.root, root)) return;
      state = { ...state, checking: false, toolsError: String((e && e.message) || e) };
    }
    changed.Fire();
  }

  // Rewrites the helper from scratch: clears the cached helper path and writes
  // it directly with Node first (bypassing a full plugin data quota), then
  // rechecks scanner status.
  function repairHelper() {
    if (state.checking) return;
    helperReady = undefined;
    preferNodeOnce = true;
    loadStatus(state.root);
  }

  // ---------- actions ----------
  function setScope(value) {
    if (state.scanning || state.installing) return;
    const scope = value === "full" ? "full" : "local";
    if (scope === state.scope) return;
    state = { ...state, scope, scanError: "" };
    changed.Fire();
  }

  function switchTab(value) {
    const tab = TABS.includes(value) ? value : "overview";
    if (tab === state.tab) return;
    const findingsTab = !!TAB_CATEGORY[tab];
    state = { ...state, tab, ...(findingsTab ? { severity: "all", limit: PAGE } : {}) };
    changed.Fire();
  }

  function openToolsTab() {
    if (state.tab === "tools") return;
    state = { ...state, tab: "tools" };
    changed.Fire();
  }

  function setSeverity(value) {
    const severity = value === "all" || SEVERITIES.includes(value) ? value : "all";
    if (severity === state.severity) return;
    state = { ...state, severity, limit: PAGE };
    changed.Fire();
  }

  function clearFilters() {
    state = { ...state, severity: "all", limit: PAGE };
    changed.Fire();
  }

  function showMoreSuggestions() {
    state = { ...state, suggestionLimit: Math.max(SUGGESTION_PAGE, Number(state.suggestionLimit) || SUGGESTION_PAGE) + SUGGESTION_PAGE };
    changed.Fire();
  }

  function toggleFinding(id) {
    if (!id) return;
    const expanded = { ...(state.expanded || {}) };
    if (expanded[id]) delete expanded[id];
    else expanded[id] = true;
    state = { ...state, expanded };
    changed.Fire();
  }

  function showMore() {
    state = { ...state, limit: Math.max(PAGE, state.limit) + PAGE };
    changed.Fire();
  }

  function toggleSection(id, open) {
    state = { ...state, sections: { ...(state.sections || {}), [id]: !!open } };
    changed.Fire();
  }

  function startScan() {
    const root = workspaceRoot();
    if (!root) {
      state = { ...state, scanError: "This window has no workspace folder to scan." };
      changed.Fire();
      return;
    }
    if (state.scanning || state.installing) return;
    const request = ++scanRequest;
    const scope = state.scope === "full" ? "full" : "local";
    const timeout = scope === "full" ? 600 : 360;
    state = { ...state, root, scanning: true, scanError: "", installNote: "" };
    changed.Fire();
    task.spawn(async () => {
      try {
        const { data } = await runCli(withDataDir(["scan", "--workspace", root, "--scope", scope]), timeout);
        if (request !== scanRequest || !sameRoot(state.root, root)) return;
        if (!data || !data.ok) throw new Error((data && data.error) || "The scan helper returned no result.");
        if (!data.summary || !Array.isArray(data.findings)) throw new Error("The scan helper returned an unexpected result.");
        rememberScan(data);
        state = {
          ...state,
          scanning: false,
          scan: data,
          scanError: "",
          expanded: {},
          limit: PAGE,
          suggestionLimit: SUGGESTION_PAGE,
          severity: "all",
        };
      } catch (e) {
        if (request !== scanRequest || !sameRoot(state.root, root)) return;
        state = { ...state, scanning: false, scanError: String((e && e.message) || e) };
      }
      changed.Fire();
    });
  }

  function refreshAction() {
    if (state.scanning || state.installing || !state.root) return;
    if (!state.tools) {
      loadStatus(state.root);
      return;
    }
    if (!state.tools.some(t => t.status === "ready")) {
      openToolsTab();
      return;
    }
    startScan();
  }

  function planInstall(toolId) {
    if (state.installing || state.scanning) return;
    state = { ...state, installPlan: { toolId }, installError: "", installNote: "" };
    changed.Fire();
  }

  function cancelInstall() {
    if (state.installing) return;
    state = { ...state, installPlan: null, installError: "" };
    changed.Fire();
  }

  function startInstall() {
    const plan = state.installPlan;
    if (!plan || state.installing || state.scanning) return;
    const ids = plan.toolId === "all" ? installableTools().map(t => t.id) : [plan.toolId];
    if (!ids.length) {
      state = { ...state, installPlan: null };
      changed.Fire();
      return;
    }
    const root = state.root;
    state = { ...state, installing: plan.toolId, installPlan: null, installError: "", installNote: "" };
    changed.Fire();
    task.spawn(async () => {
      const installed = [];
      let failure = "";
      for (const id of ids) {
        try {
          const { data } = await runCli(withDataDir(["install", "--tool", id]), 420);
          if (!data || !data.ok) {
            failure = (data && data.error) || ("Could not install " + toolName(id) + ".");
            break;
          }
          installed.push(id);
        } catch (e) {
          failure = String((e && e.message) || e);
          break;
        }
      }
      let tools = null;
      let platform = state.toolsPlatform;
      try {
        const status = await fetchStatus();
        tools = status.tools;
        platform = status.platform;
      } catch (_e) {
        // keep the previous tool status; the recheck button can retry
      }
      if (!sameRoot(state.root, root)) return;
      const next = {
        ...state,
        installing: "",
        installError: failure,
        installNote: installed.length ? "Installed " + joinNames(installed.map(toolName)) + ". Run a scan when ready." : "",
      };
      if (tools) {
        next.tools = tools;
        next.toolsPlatform = platform;
        next.toolsError = "";
      }
      state = next;
      changed.Fire();
    });
  }

  // ---------- formatting ----------
  function fmtDuration(ms) {
    const v = Number(ms);
    if (!Number.isFinite(v) || v < 0) return "";
    if (v < 1000) return Math.round(v) + " ms";
    const sec = v / 1000;
    return (sec < 10 ? sec.toFixed(1) : String(Math.round(sec))) + " s";
  }

  function fmtMB(n) {
    const v = Number(n) || 0;
    return String(Math.round(v * 10) / 10);
  }

  function joinNames(list) {
    const items = (list || []).map(String);
    if (items.length <= 1) return items.join("");
    return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
  }

  function fmtWhen(iso) {
    const ms = Date.parse(iso || "");
    if (!Number.isFinite(ms)) return "";
    try {
      if (I18n && typeof I18n.Date === "function") {
        const text = I18n.Date(ms, "dateTime");
        if (text) return String(text);
      }
    } catch (_e) {
      // fall back to a plain timestamp
    }
    return String(iso).replace("T", " ").slice(0, 19) + " UTC";
  }

  function toolStateText(t) {
    if (t.status === "ready") return t.pinned ? "ready" : "v" + (t.installedVersion || "?") + " on PATH";
    if (t.status === "missing") return "not installed";
    if (t.status === "incompatible") return "unsupported version";
    if (t.status === "unsupported") return "no pinned build";
    if (t.status === "error") return "needs reinstall";
    return t.status || "unknown";
  }

  function statusLabel(t) {
    if (t.status === "ready") return t.pinned ? "Ready · pinned" : "Ready · system";
    if (t.status === "missing") return "Not installed";
    if (t.status === "incompatible") return "Wrong version";
    if (t.status === "unsupported") return "No pinned build";
    if (t.status === "error") return "Needs reinstall";
    return t.status || "Unknown";
  }

  function toolTone(t) {
    if (t.status === "ready") return t.pinned ? "success" : "warning";
    if (t.status === "missing") return "neutral";
    if (t.status === "unsupported") return "warning";
    return "danger";
  }

  function runStatusText(r) {
    if (r.status === "missing") return "not installed";
    if (r.status === "incompatible") return "unsupported version";
    if (r.status === "unsupported") return "no pinned build";
    if (r.status === "error") return "failed" + (r.error ? ": " + String(r.error).slice(0, 120) : "");
    return r.status || "unknown";
  }

  function worstSeverity(bySeverity) {
    for (const sev of SEVERITIES) {
      if ((bySeverity && bySeverity[sev]) > 0) return sev;
    }
    return "";
  }

  function worstSeverityText(bySeverity) {
    const sev = worstSeverity(bySeverity);
    if (!sev) return "";
    return (bySeverity[sev] || 0) + " " + SEVERITY_WORD[sev];
  }

  function scanMeta(scan) {
    const runs = Array.isArray(scan.tools) ? scan.tools : [];
    const ran = runs.filter(r => r.status === "ok").length;
    const parts = [ran + " of " + runs.length + " scanner" + (runs.length === 1 ? "" : "s") + " ran"];
    if (scan.durationMs != null) parts.push(fmtDuration(scan.durationMs));
    const when = fmtWhen(scan.endedAt);
    if (when) parts.push(when);
    return parts.join(" · ");
  }

  function rankSeverity(severity) {
    const i = SEVERITIES.indexOf(severity);
    return i === -1 ? SEVERITIES.length : i;
  }

  function sortFindings(list) {
    return list.slice().sort((a, b) => {
      const sev = rankSeverity(a.severity) - rankSeverity(b.severity);
      if (sev) return sev;
      const cat = (CATEGORY_RANK[a.category] == null ? 9 : CATEGORY_RANK[a.category]) - (CATEGORY_RANK[b.category] == null ? 9 : CATEGORY_RANK[b.category]);
      if (cat) return cat;
      const pathCmp = String(a.path || "").localeCompare(String(b.path || ""));
      if (pathCmp) return pathCmp;
      const lineCmp = (Number(a.line) || 0) - (Number(b.line) || 0);
      if (lineCmp) return lineCmp;
      return String(a.ruleId || "").localeCompare(String(b.ruleId || ""));
    });
  }

  function locationText(f) {
    if (f.category === "dependency" && f.package) {
      const p = f.package;
      const arrow = p.fixedVersion ? " → " + p.fixedVersion : " → no fixed version";
      return (p.name || "?") + "@" + (p.version || "?") + arrow + (f.path ? "  ·  " + f.path : "");
    }
    if (!f.path) return f.ruleId || "";
    return f.path + (f.line ? ":" + f.line + (f.column ? ":" + f.column : "") : "");
  }

  // ---------- suggestions ----------
  // Grouped, prioritized fixes derived from the findings of a scan. Suggestions are
  // informational only: nothing here edits, patches or suppresses anything.
  function buildSuggestions(findings) {
    const groups = new Map();
    const add = (key, seed, f, location) => {
      let g = groups.get(key);
      if (!g) {
        g = {
          key,
          severity: f.severity,
          category: f.category,
          tab: CATEGORY_TAB[f.category] || "overview",
          title: seed.title,
          action: seed.action,
          count: 0,
          findings: [],
          locations: [],
          advisories: [],
          fixedVersion: seed.fixedVersion || "",
          packageName: seed.packageName || "",
          packageVersion: seed.packageVersion || "",
        };
        groups.set(key, g);
      }
      g.count += 1;
      if (f.id && !g.findings.includes(f.id)) g.findings.push(f.id);
      if (location && !g.locations.includes(location)) g.locations.push(location);
      if (seed.advisory && !g.advisories.includes(seed.advisory)) g.advisories.push(seed.advisory);
      if (rankSeverity(f.severity) < rankSeverity(g.severity)) g.severity = f.severity;
    };
    for (const f of Array.isArray(findings) ? findings : []) {
      if (!f || typeof f !== "object") continue;
      if (f.category === "dependency") {
        const p = f.package || {};
        const fixed = p.fixedVersion || "";
        const name = p.name || f.ruleId || "package";
        const version = p.version || "?";
        const manifest = p.manifest || f.path || "";
        const key = ["dependency", manifest, p.ecosystem || "", name, version, fixed].join("|");
        add(key, {
          title: fixed
            ? "Upgrade " + name + " " + version + " to " + fixed + " or later"
            : "Review " + name + " " + version + " (no fixed version listed)",
          action: f.remediation || (fixed
            ? "Upgrade " + name + " to " + fixed + " or later, then refresh the lockfile."
            : "No fixed version is listed in the advisory data. Review the advisory and consider replacing or isolating the package."),
          advisory: f.ruleId || "",
          fixedVersion: fixed,
          packageName: name,
          packageVersion: version,
        }, f, manifest);
      } else if (f.category === "secret") {
        const rule = f.ruleId || "secret";
        const key = ["secret", rule, f.remediation || ""].join("|");
        add(key, {
          title: f.title || "Rotate exposed credential (" + rule + ")",
          action: f.remediation || "Rotate or revoke the exposed credential, remove it from the codebase, and purge it from version history if it was committed.",
          advisory: "",
        }, f, f.path ? f.path + (f.line ? ":" + f.line : "") : "");
      } else {
        const rule = f.ruleId || "";
        const key = ["sast", rule, f.remediation || ""].join("|");
        add(key, {
          title: f.title || rule || "Review code finding",
          action: f.remediation || "Review this code pattern and remove the risky construct.",
          advisory: "",
        }, f, f.path ? f.path + (f.line ? ":" + f.line : "") : "");
      }
    }
    return Array.from(groups.values()).sort((a, b) => {
      const sev = rankSeverity(a.severity) - rankSeverity(b.severity);
      if (sev) return sev;
      const cat = (CATEGORY_RANK[a.category] == null ? 9 : CATEGORY_RANK[a.category]) - (CATEGORY_RANK[b.category] == null ? 9 : CATEGORY_RANK[b.category]);
      if (cat) return cat;
      const count = b.count - a.count;
      if (count) return count;
      return String(a.title || "").localeCompare(String(b.title || ""));
    });
  }

  // Last scan per workspace for this window, so MCP tools can answer after the
  // panel moved to another workspace. Kept in memory only; never written to disk.
  const scanCache = new Map();
  function cacheKey(root) {
    return normRoot(root).toLowerCase();
  }
  function rememberScan(scan) {
    if (!scan || !scan.workspace) return;
    const key = cacheKey(scan.workspace);
    scanCache.delete(key);
    scanCache.set(key, scan);
    while (scanCache.size > 4) scanCache.delete(scanCache.keys().next().value);
  }
  function cachedScan(root) {
    if (!root) return null;
    const hit = scanCache.get(cacheKey(root));
    if (hit) return hit;
    if (state.scan && sameRoot(state.scan.workspace, root)) return state.scan;
    return null;
  }

  // ---------- UI atoms ----------
  function txt(value, extra) {
    return ui.text(value, Object.assign({ size: 12, wrap: true }, extra || {}));
  }

  function badge(text, variant, extra) {
    return ui.badge(Object.assign({ text, variant: variant || "neutral", standard: true }, extra || {}));
  }

  function card(children, extra) {
    return ui.col(
      Object.assign({ w: "full", gap: 10, pad: 12, radius: 12, fill: "surface-1", border: "border-weak", borderWidth: 1 }, extra || {}),
      children.filter(Boolean)
    );
  }

  function kv(label, value, opts) {
    if (value === null || value === undefined || value === "") return null;
    const options = Object.assign({ size: 11, color: "text-weak", grow: 1, wrap: true, selectable: true }, opts || {});
    return ui.row({ w: "full", gap: 6 }, [
      ui.text(label, { size: 10, weight: "semibold", color: "text-weaker", w: 64, shrink: false }),
      ui.text(String(value), options),
    ]);
  }

  function toolChips(tools) {
    if (!tools || !tools.length) return null;
    return ui.row({ w: "full", wrap: true, gap: 6, align: "center" }, tools.map(t =>
      badge(t.name + " · " + toolStateText(t), toolTone(t), { key: "chip-" + t.id })
    ));
  }

  // ---------- header ----------
  function headerBlock(root) {
    return card([
      ui.row({ w: "full", align: "center", gap: 8 }, [
        ui.icon("security", { size: 18, color: "icon-weak" }),
        ui.text("Workspace Security", { size: 20, weight: "bold", color: "text-strong", grow: 1, truncate: true }),
        ui.iconButton({
          key: "security-rescan",
          icon: "refresh",
          label: "Rescan workspace security",
          disabled: state.scanning || !!state.installing || !root || !state.tools,
          onPress: () => refreshAction(),
        }),
      ]),
      root
        ? ui.text(root, { size: 11, color: "text-weak", mono: true, selectable: true, wrap: true })
        : ui.text("Open a workspace session to scan its files.", { size: 11, color: "status-warning", wrap: true }),
      ui.text("Report-only · nothing is edited, fixed or suppressed", { size: 10, color: "text-weaker", wrap: true }),
    ], { pad: 10, gap: 4, fill: "bg-base", borderWidth: 0 });
  }

  // ---------- posture ----------
  function scanControls(root, tools) {
    const scope = state.scope;
    const needed = neededFor(scope);
    const known = Array.isArray(tools);
    const ready = new Set((known ? tools : []).filter(t => t.status === "ready").map(t => t.id));
    const missingNeeded = known ? needed.filter(id => !ready.has(id)).map(toolName) : [];
    const anyNeededReady = known && needed.some(id => ready.has(id));
    const busy = state.scanning || !!state.installing || !root || !known;
    let primary = "scan";
    let label = "Scan workspace";
    let aria = "Run workspace security scan (" + (scope === "full" ? "full scope: code, secrets and dependencies" : "local scope: code and secrets") + ")";
    if (known && !anyNeededReady) {
      label = "Set up tools";
      aria = "Open Tools to install scanners";
      primary = "tools";
    } else if (state.scanning) {
      label = "Scanning…";
    }

    const rows = [
      ui.segmented({
        key: "scan-scope",
        w: "full",
        showLabels: true,
        value: scope,
        items: [
          { id: "local", label: "Local · code + secrets" },
          { id: "full", label: "Full · + dependencies" },
        ],
        onChange: ev => setScope(ev && ev.value),
      }),
      txt(
        scope === "full"
          ? "Full scope runs Foxguard, Gitleaks and OSV-Scanner. OSV-Scanner sends package names and versions to api.osv.dev; source code is not sent."
          : "Local scope runs Foxguard (code) and Gitleaks (secrets) offline. Dependency advisories are not checked.",
        { size: 11, color: "text-weak" }
      ),
    ];
    if (known && missingNeeded.length) {
      const scopeName = scope === "full" ? "Full scope" : "Local scope";
      const message = anyNeededReady
        ? scopeName + " needs " + joinNames(needed.map(toolName)) +
          ". Missing: " + missingNeeded.join(", ") + ". A scan still runs the ready scanners and is marked partial."
        : scopeName + " needs " + joinNames(needed.map(toolName)) +
          ". Install pinned scanners from the Tools tab. Nothing is downloaded without your confirmation.";
      rows.push(ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
        ui.text(message, { size: 11, color: "status-warning", grow: 1, wrap: true }),
        ui.button({
          key: "scan-open-tools",
          text: "Tools",
          variant: "outline",
          size: "small",
          label: "Open Tools to manage scanners",
          disabled: !!state.installing || state.scanning,
          onPress: () => openToolsTab(),
        }),
      ]));
    }
    rows.push(ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
      ui.button({
        key: "scan-run",
        text: label,
        variant: "primary",
        label: aria,
        loading: state.scanning,
        disabled: busy,
        onPress: () => {
          if (state.scanning || state.installing) return;
          if (primary === "tools") openToolsTab();
          else startScan();
        },
      }),
    ]));
    if (state.scanning) {
      rows.push(ui.progressBar({ key: "scan-progress", w: "full", indeterminate: true, tone: "accent", height: 4 }));
      rows.push(txt(
        scope === "full"
          ? "Running Foxguard and Gitleaks, then querying OSV advisories…"
          : "Running Foxguard and Gitleaks locally…",
        { size: 11, color: "text-weak" }
      ));
    }
    return ui.col({ w: "full", gap: 8 }, rows.filter(Boolean));
  }

  function severityRibbon(bySeverity, total) {
    const parts = SEVERITIES.map(s => ({ id: s, value: bySeverity[s] || 0, color: SEVERITY_COLOR[s] })).filter(p => p.value > 0);
    const bar = ui.row(
      { key: "severity-ribbon", w: "full", h: 10, radius: 5, clip: 5, gap: 2, fill: "surface-3", dir: "ltr" },
      parts.map(p => ui.box({ key: "ribbon-" + p.id, w: (p.value / total * 100) + "%", h: 10, fill: p.color }))
    );
    const legend = ui.row(
      { w: "full", wrap: true, gap: 10, align: "center" },
      SEVERITIES.filter(s => s !== "unknown" || (bySeverity[s] || 0) > 0).map(s =>
        ui.row({ key: "legend-" + s, align: "center", gap: 4 }, [
          ui.box({ w: 8, h: 8, radius: 4, fill: SEVERITY_COLOR[s], shrink: false }),
          ui.text(SEVERITY_LABEL[s] + " " + (bySeverity[s] || 0), { size: 11, color: "text-weak", mono: true, tabular: true, dir: "ltr" }),
        ])
      )
    );
    return ui.col({ key: "severity-summary", w: "full", gap: 6 }, [bar, legend]);
  }

  function worstCategory(findings, category) {
    let worst = "";
    for (const f of findings) {
      if (!f || f.category !== category) continue;
      if (!worst || rankSeverity(f.severity) < rankSeverity(worst)) worst = f.severity;
    }
    return worst;
  }

  function summaryTile(tab, title, data) {
    return ui.col({ key: "tile-" + tab, gap: 4, pad: 10, radius: 10, fill: "surface-1", border: "border-weak", borderWidth: 1, grow: 1, minW: 132 }, [
      ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
        ui.text(title, { size: 11, weight: "semibold", color: "text-weak", grow: 1 }),
        badge(data.badgeText, data.badgeTone || "neutral", { key: "tile-badge-" + tab }),
      ]),
      ui.metric({ key: "tile-metric-" + tab, value: data.count, text: data.text, size: 24, weight: "bold", color: "text-strong", dir: "ltr" }),
      ui.text(data.detail, { size: 10, color: "text-weaker", wrap: true }),
      ui.row({ w: "full", align: "center" }, [
        ui.button({
          key: "tile-open-" + tab,
          text: data.buttonText || "Open",
          variant: "ghost",
          size: "small",
          label: "Open " + title + " tab",
          onPress: () => switchTab(tab),
        }),
      ]),
    ]);
  }

  function categoryTiles(scan) {
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    const summary = scan.summary || {};
    const byCat = summary.byCategory || {};
    const runs = Array.isArray(scan.tools) ? scan.tools : [];
    const run = id => runs.find(r => r.id === id);
    const suggestions = buildSuggestions(findings);
    const tile = (tab, category, title, noun, emptyDetail) => {
      const count = byCat[category] || 0;
      const worst = worstCategory(findings, category);
      const runInfo = run(CATEGORY_TOOL[category]);
      const skipped = category === "dependency" && scan.scope !== "full";
      const ran = !!runInfo && runInfo.status === "ok";
      const badgeText = skipped ? "Not checked" : !ran ? "Did not run" : worst ? SEVERITY_LABEL[worst] : "None";
      const badgeTone = skipped || !ran ? "warning" : worst ? SEVERITY_TONE[worst] : "success";
      let detail;
      if (skipped) detail = "Not checked in Local scope. Choose Full scope and scan again.";
      else if (!ran) detail = (runInfo ? runInfo.name + " did not finish" : "Scanner did not run") + "; the scan is partial.";
      else if (count === 0) detail = emptyDetail;
      else detail = count + " " + noun + (count === 1 ? "" : "s") + (worst ? " · highest " + SEVERITY_LABEL[worst] : "");
      return summaryTile(tab, title, {
        count: skipped || !ran ? 0 : count,
        text: skipped || !ran ? "—" : String(count),
        badgeText,
        badgeTone,
        detail,
      });
    };
    return ui.row({ key: "category-tiles", w: "full", wrap: true, gap: 8, align: "stretch" }, [
      tile("code", "sast", "Code", "finding", "No code findings."),
      tile("secrets", "secret", "Secrets", "finding", "No exposed credentials found."),
      tile("dependencies", "dependency", "Dependencies", "advisory", "No dependency advisories found."),
      summaryTile("suggestions", "Suggestions", {
        count: suggestions.length,
        text: String(suggestions.length),
        badgeText: suggestions.length ? (suggestions.length === 1 ? "1 action" : suggestions.length + " actions") : "None",
        badgeTone: suggestions.length ? "accent" : "success",
        detail: suggestions.length ? "Grouped fixes derived from these findings." : "Nothing suggested for these findings.",
        buttonText: "Review",
      }),
    ]);
  }

  function overviewCards(root, scan) {
    const tools = state.tools;

    if (!root) {
      return [card([
        ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
          ui.text("No workspace folder", { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
          badge("Idle", "neutral"),
        ]),
        txt("Open a project session, then return here to check scanners and scan its files. Nothing is downloaded or scanned until you ask.", { size: 11, color: "text-weak" }),
      ], { key: "posture" })];
    }

    if (!tools) {
      if (state.toolsError) {
        return [card([
          ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
            ui.text("Scanner status unavailable", { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
            badge("Helper error", "danger"),
          ]),
          txt(state.toolsError, { color: "status-danger" }),
          txt("The helper could not check local scanners. Repair helper rewrites the helper file directly with Node (for example when the plugin data quota is full) and checks the scanners again. Node.js must be installed and available on PATH.", { size: 11, color: "text-weak" }),
          ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
            ui.button({
              key: "repair-helper",
              text: state.checking ? "Repairing…" : "Repair helper",
              variant: "primary",
              size: "small",
              label: "Repair helper file and recheck scanners",
              loading: state.checking,
              disabled: state.checking,
              onPress: () => repairHelper(),
            }),
            ui.button({
              key: "recheck-tools",
              text: "Recheck tools",
              variant: "outline",
              size: "small",
              label: "Recheck scanner status",
              loading: state.checking,
              disabled: state.checking,
              onPress: () => loadStatus(state.root),
            }),
          ]),
        ], { key: "posture" })];
      }
      return [card([
        ui.text("Checking local scanners", { size: 13, weight: "semibold", color: "text-strong" }),
        ui.progressBar({ key: "status-progress", w: "full", indeterminate: true, tone: "accent", height: 4 }),
        txt("Looking for Foxguard, Gitleaks and OSV-Scanner. Nothing is downloaded or scanned automatically.", { size: 11, color: "text-weak" }),
      ], { key: "posture" })];
    }

    if (!scan) {
      return [
        card([
          ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
            ui.text("Scan workspace", { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
            state.scanError ? badge("Scan failed", "danger") : badge("No scan yet", "neutral"),
          ]),
          txt("Choose a scope and run a scan. Nothing runs until you press Scan workspace.", { size: 11, color: "text-weak" }),
          state.scanError ? txt(state.scanError, { color: "status-danger" }) : null,
          scanControls(root, tools),
        ], { key: "posture" }),
        findingsPlaceholder(),
      ];
    }

    const summary = scan.summary || {};
    const posture = scan.posture || {};
    const bySeverity = summary.bySeverity || {};
    const total = summary.total || 0;
    const incomplete = !!summary.incomplete;
    const failedRuns = (Array.isArray(scan.tools) ? scan.tools : []).filter(r => r.status !== "ok");
    const failedText = failedRuns.map(r => r.name + " (" + runStatusText(r) + ")").join(", ");
    const complete = !!posture.complete && !incomplete;
    const gradeTone = !complete ? "warning" : posture.grade === "A" || posture.grade === "B" ? "success" : posture.grade === "C" ? "warning" : "danger";
    const stateBadge = complete
      ? badge(posture.label || "Scanned", posture.status === "clean" ? "success" : posture.status === "action" ? "danger" : "warning")
      : badge("Incomplete scan", "warning");
    const scoreText = complete && posture.score != null ? String(posture.score) : "—";
    const scopeBadge = scan.scope === "full" ? badge("Full scope", "accent") : badge("Code + secrets", "neutral");

    const rows = [
      ui.row({ w: "full", align: "center", gap: 12, wrap: true }, [
        ui.col({ gap: 0, align: "center", minW: 78 }, [
          ui.metric({
            key: "posture-score",
            value: complete && posture.score != null ? posture.score : 0,
            text: scoreText,
            size: 38,
            weight: "bold",
            color: "text-strong",
            dir: "ltr",
          }),
          ui.text("out of 100", { size: 10, color: "text-weaker", dir: "ltr" }),
        ]),
        ui.col({ gap: 5, grow: 1, minW: 0 }, [
          ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
            complete ? badge("Grade " + posture.grade, gradeTone) : null,
            stateBadge,
            scopeBadge,
          ].filter(Boolean)),
          txt(
            complete
              ? posture.status === "clean"
                ? "No findings in the scanned scope."
                : posture.status === "action"
                  ? "Critical or high findings need attention before shipping."
                  : "Medium or low findings are worth a look."
              : "Score withheld: " + (failedText ? failedText + " did not finish." : "a requested scanner did not finish."),
            { size: 12, color: "text-weak" }
          ),
          ui.text(scanMeta(scan), { size: 10, color: "text-weaker", wrap: true }),
        ]),
      ]),
    ];
    if (incomplete) {
      rows.push(txt(
        "Partial results. " + (failedText ? failedText + " did not run." : "A requested scanner did not run.") + " Missing scanners are never treated as clean.",
        { size: 11, color: "status-warning" }
      ));
    }
    if (total > 0) {
      rows.push(severityRibbon(bySeverity, total));
    } else {
      rows.push(txt(
        incomplete ? "No findings were reported by the scanners that completed." : "No findings were reported in this scope.",
        { size: 11, color: "text-weak" }
      ));
    }
    if (summary.truncated) {
      rows.push(txt(
        "The list shows the first " + (Array.isArray(scan.findings) ? scan.findings.length : 0) + " of " + total + " findings. Counts and score include every finding.",
        { size: 11, color: "status-warning" }
      ));
    }
    if (scan.scope !== "full") {
      rows.push(txt("Code and secrets only. Dependency advisories were not checked in this scan.", { size: 11, color: "text-weak" }));
    }
    rows.push(ui.divider({ w: "full", color: "border-weak" }));
    rows.push(scanControls(root, tools));
    const out = [card(rows, { key: "posture" })];
    if (total === 0) out.push(cleanState(scan));
    out.push(categoryTiles(scan));
    return out;
  }

  function staleBanner() {
    if (!state.scanError || !state.scan) return null;
    return ui.col({ key: "scan-error", w: "full", gap: 3, pad: 10, radius: 10, fill: "surface-2" }, [
      ui.text("Latest scan failed", { size: 12, weight: "semibold", color: "status-danger" }),
      txt(state.scanError, { size: 11, color: "status-danger" }),
      ui.text("Showing the last successful scan from " + fmtWhen(state.scan.endedAt) + ".", { size: 11, color: "text-weak", wrap: true }),
    ]);
  }

  // ---------- findings ----------
  function stepRow(n, title, body) {
    return ui.row({ w: "full", gap: 8 }, [
      ui.text(n, { size: 11, weight: "bold", color: "accent", mono: true, w: 14, shrink: false, dir: "ltr" }),
      ui.col({ gap: 2, grow: 1, minW: 0 }, [
        ui.text(title, { size: 12, weight: "semibold", color: "text-strong" }),
        ui.text(body, { size: 11, color: "text-weak", wrap: true }),
      ]),
    ]);
  }

  function findingsPlaceholder() {
    if (state.scanning) {
      return card([
        ui.col({ w: "full", align: "center", gap: 8, py: 14 }, [
          ui.progressBar({ key: "placeholder-progress", w: 180, indeterminate: true, tone: "accent" }),
          ui.text("Scanning workspace…", { size: 12, color: "text-weak" }),
          ui.text(
            state.scope === "full"
              ? "Foxguard and Gitleaks run locally; OSV-Scanner checks dependencies online."
              : "Foxguard and Gitleaks run locally. Nothing leaves this machine.",
            { size: 11, color: "text-weaker", wrap: true }
          ),
        ]),
      ], { key: "scanning-card" });
    }
    return card([
      ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
        ui.text("How a scan works", { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
        badge("Nothing runs automatically", "neutral"),
      ]),
      stepRow("1", "Scanners", "Foxguard (code), Gitleaks (secrets) and OSV-Scanner (dependencies) are pinned single binaries. Install them from the Tools tab only when you choose to."),
      stepRow("2", "Scope", "Local checks code and secrets offline. Full adds dependency advisories and sends package names and versions to api.osv.dev."),
      stepRow("3", "Results", "Findings are split into Code, Secrets and Dependencies tabs, with grouped suggestions in their own tab. Secrets are always redacted. Report-only."),
    ], { key: "how-it-works" });
  }

  function noScanTab(tab) {
    const title = tab === "suggestions" ? "Suggestions"
      : tab === "code" ? "Code findings"
        : tab === "secrets" ? "Secret findings" : "Dependency advisories";
    return card([
      ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
        ui.text(title, { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
        badge("No scan yet", "neutral"),
      ]),
      txt("Run a scan from Overview to see results here. Nothing runs automatically.", { size: 11, color: "text-weak" }),
      ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
        ui.button({
          key: "go-overview",
          text: "Open Overview",
          variant: "outline",
          size: "small",
          label: "Open Overview to run a scan",
          onPress: () => switchTab("overview"),
        }),
      ]),
    ], { key: "no-scan-" + tab });
  }

  function cleanState(scan) {
    const runs = Array.isArray(scan.tools) ? scan.tools : [];
    const incomplete = !!(scan.summary && scan.summary.incomplete);
    const ranList = runs.filter(r => r.status === "ok").map(r => r.name + " v" + (r.version || "?") + " (" + String(r.role || "").toLowerCase() + ")");
    const notRun = runs.filter(r => r.status !== "ok").map(r => r.name + " — " + runStatusText(r));
    const skipped = scan.scope !== "full" ? ["Dependency advisories (OSV-Scanner) — not in Local scope"] : [];
    return card([
      ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
        badge(incomplete ? "No findings from completed scanners" : "No findings", incomplete ? "neutral" : "success"),
      ]),
      txt(
        incomplete
          ? "The scanners that finished found nothing. The scan is partial, so this is not a clean result."
          : "The scanners found no issues in the files and lockfiles they checked.",
        { size: 12, color: "text-weak" }
      ),
      kv("Scanned", ranList.length ? ranList.join(", ") : "No scanner completed."),
      (notRun.length || skipped.length) ? kv("Not scanned", notRun.concat(skipped).join(" · ")) : null,
    ], { key: "clean-state" });
  }

  function findingDetails(f, toolMeta) {
    const rows = [];
    if (f.message) rows.push(txt(f.message, { size: 12, color: "text-base", selectable: true }));
    if (f.evidenceNote) rows.push(txt(f.evidenceNote, { size: 11, color: "text-weak" }));
    if (f.evidence) rows.push(kv("Snippet", f.evidence, { mono: true }));
    for (const c of Array.isArray(f.context) ? f.context : []) rows.push(kv(c.label || "Context", c.text || ""));
    if (f.details && f.details !== f.message) rows.push(txt(f.details, { size: 11, color: "text-weak", selectable: true }));
    if (f.remediation) rows.push(kv("Fix", f.remediation));
    if (f.package) {
      const p = f.package;
      rows.push(kv("Package", (p.name || "?") + "@" + (p.version || "?") + (p.ecosystem ? " · " + p.ecosystem : ""), { mono: true }));
      rows.push(kv("Fixed in", p.fixedVersion || "No fixed version listed"));
      if (p.manifest) rows.push(kv("Manifest", p.manifest, { mono: true }));
    }
    if (Array.isArray(f.aliases) && f.aliases.length) rows.push(kv("Aliases", f.aliases.join(", "), { mono: true }));
    if (Array.isArray(f.cwe) && f.cwe.length) rows.push(kv("CWE", f.cwe.join(", "), { mono: true }));
    if (Array.isArray(f.references) && f.references.length) rows.push(kv("References", f.references.slice(0, 3).join("\n"), { mono: true }));
    if (Number.isFinite(f.confidence)) rows.push(kv("Confidence", Math.round(f.confidence * 100) + "%"));
    if (Array.isArray(f.tags) && f.tags.length) rows.push(kv("Tags", f.tags.join(", ")));
    rows.push(kv("Severity", (SEVERITY_LABEL[f.severity] || "Unrated") + (f.severitySource ? " · " + f.severitySource : "")));
    rows.push(kv("Tool", toolMeta));
    if (f.category === "secret") {
      rows.push(txt("Secret value redacted: Gitleaks runs with --redact=100 and matched values are removed before results reach this panel.", { size: 10, color: "text-weaker" }));
    }
    return ui.col({ key: "details-" + f.id, w: "full", gap: 4, pad: 8, radius: 8, fill: "surface-2" }, rows.filter(Boolean));
  }

  function findingCard(f, scan) {
    const open = !!state.expanded[f.id];
    const runs = Array.isArray(scan.tools) ? scan.tools : [];
    const run = runs.find(r => r.id === f.tool);
    const toolMeta = f.tool + (run && run.version ? " " + run.version : "") + (run && run.source ? " · " + run.source : "");
    const rows = [
      ui.box({ w: "full", h: 3, radius: 2, fill: SEVERITY_COLOR[f.severity] || "text-weaker" }),
      ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
        badge(SEVERITY_LABEL[f.severity] || "Unrated", SEVERITY_TONE[f.severity] || "neutral", { key: "sev-" + f.id }),
        ui.text(CATEGORY_TAG[f.category] || String(f.category || "").toUpperCase(), { size: 10, weight: "semibold", color: "text-weaker", mono: true, dir: "ltr", shrink: false }),
        ui.text(f.title || f.ruleId || "Finding", { size: 13, weight: "semibold", color: "text-strong", grow: 1, wrap: true }),
      ]),
    ];
    const loc = locationText(f);
    if (loc) rows.push(ui.text(loc, { size: 11, color: "text-weak", mono: true, selectable: true, wrap: true, dir: "ltr" }));
    rows.push(ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
      ui.text(f.tool + " · " + (f.ruleId || "rule"), { size: 10, color: "text-weaker", mono: true, grow: 1, wrap: true }),
      ui.button({
        key: "toggle-" + f.id,
        text: open ? "Hide" : "Details",
        variant: "ghost",
        size: "small",
        pressed: open,
        label: (open ? "Hide details for " : "Show details for ") + (f.title || f.ruleId || "finding"),
        onPress: () => toggleFinding(f.id),
      }),
    ]));
    if (open) rows.push(findingDetails(f, toolMeta));
    return ui.col({ key: "finding-" + f.id, w: "full", gap: 6, pad: 10, radius: 10, fill: "surface-1", border: "border-weak", borderWidth: 1 }, rows.filter(Boolean));
  }

  function categoryMeta(category) {
    if (category === "sast") {
      return {
        title: "Code findings",
        description: "Foxguard static analysis for injection, unsafe API use and risky patterns in source files. Runs offline and only reads the workspace.",
        empty: "No code findings",
        emptyBody: "Foxguard found no matching issues in the scanned source files.",
        noun: "finding",
      };
    }
    if (category === "secret") {
      return {
        title: "Secret findings",
        description: "Gitleaks scans the working tree for exposed credentials. Matched values are redacted by the scanner and stripped again by the helper.",
        empty: "No secrets found",
        emptyBody: "Gitleaks found no exposed credentials in the working tree.",
        noun: "finding",
      };
    }
    return {
      title: "Dependency advisories",
      description: "OSV-Scanner checks lockfiles against known advisories. Fixed versions come from advisory data; package names and versions are sent to api.osv.dev.",
      empty: "No dependency advisories",
      emptyBody: "OSV-Scanner found no known advisories in the lockfiles it checked.",
      noun: "advisory",
    };
  }

  function scannerNotice(scan, category) {
    const runs = Array.isArray(scan.tools) ? scan.tools : [];
    const runInfo = runs.find(r => r.id === CATEGORY_TOOL[category]);
    if (category === "dependency" && scan.scope !== "full") {
      return card([
        ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
          ui.text("Dependencies were not checked", { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
          badge("Local scope", "neutral"),
        ]),
        txt("This scan used Local scope, which runs Foxguard (code) and Gitleaks (secrets) offline. Choose Full scope on Overview and scan again to query OSV-Scanner.", { size: 11, color: "text-weak" }),
        ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
          ui.button({
            key: "deps-open-overview",
            text: "Open Overview",
            variant: "outline",
            size: "small",
            label: "Open Overview to choose Full scope",
            onPress: () => switchTab("overview"),
          }),
        ]),
      ], { key: "category-notice-dependency" });
    }
    if (!runInfo || runInfo.status !== "ok") {
      const name = runInfo ? runInfo.name : "The scanner";
      const detail = runInfo ? (runInfo.error || runStatusText(runInfo)) : "The scanner did not run.";
      return card([
        ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
          ui.text(name + " did not finish", { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
          badge("Partial scan", "warning"),
        ]),
        txt(detail, { size: 11, color: "status-warning", selectable: true }),
        txt("Findings from this scanner are missing. The scan is partial and is never treated as clean.", { size: 11, color: "text-weak" }),
      ], { key: "category-notice-" + category });
    }
    return null;
  }

  function findingsTab(scan, category) {
    const meta = categoryMeta(category);
    const findings = (Array.isArray(scan.findings) ? scan.findings : []).filter(f => f && f.category === category);
    const notice = scannerNotice(scan, category);
    const rows = [
      ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
        ui.text(meta.title, { size: 15, weight: "bold", color: "text-strong", grow: 1 }),
        badge(findings.length + " " + meta.noun + (findings.length === 1 ? "" : "s"), findings.length ? "neutral" : "success"),
      ]),
      txt(meta.description, { size: 11, color: "text-weak" }),
    ];
    if (notice) rows.push(notice);
    if (category === "secret" && findings.length) {
      rows.push(txt("Secret value redacted: Gitleaks runs with --redact=100 and matched values are removed before results reach this panel.", { size: 10, color: "text-weaker" }));
    }
    if (!findings.length) {
      if (!notice) {
        rows.push(card([
          ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
            badge(meta.empty, "success", { key: "category-empty-badge" }),
          ]),
          txt(meta.emptyBody, { size: 12, color: "text-weak" }),
        ], { key: "category-empty-" + category }));
      }
      return ui.col({ w: "full", gap: 8 }, rows.filter(Boolean));
    }

    const bySev = {};
    for (const f of findings) bySev[f.severity] = (bySev[f.severity] || 0) + 1;
    const sevItems = [{ id: "all", label: "All" }].concat(
      SEVERITIES.filter(s => (bySev[s] || 0) > 0).map(s => ({ id: s, label: SEVERITY_LABEL[s] }))
    );
    if (sevItems.length > 1) {
      rows.push(ui.segmented({
        key: "findings-severity",
        w: "full",
        showLabels: true,
        value: state.severity === "all" || (bySev[state.severity] || 0) > 0 ? state.severity : "all",
        items: sevItems,
        onChange: ev => setSeverity(ev && ev.value),
      }));
    }
    const filtered = sortFindings(findings.filter(f => state.severity === "all" || f.severity === state.severity));
    if (!filtered.length) {
      rows.push(card([
        ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
          badge("No matches", "neutral"),
          ui.text("No findings match these filters.", { size: 12, color: "text-weak", grow: 1 }),
        ]),
        ui.row({ w: "full", gap: 8, wrap: true }, [
          ui.button({ key: "clear-filters", text: "Clear filters", variant: "outline", size: "small", label: "Clear finding filters", onPress: () => clearFilters() }),
        ]),
      ], { key: "no-matches" }));
    } else {
      const limit = Math.max(PAGE, Number(state.limit) || PAGE);
      const visible = filtered.slice(0, limit);
      for (const f of visible) rows.push(findingCard(f, scan));
      if (filtered.length > visible.length) {
        rows.push(ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
          ui.text("Showing " + visible.length + " of " + filtered.length, { size: 11, color: "text-weak", grow: 1 }),
          ui.button({ key: "show-more", text: "Show more", variant: "outline", size: "small", label: "Show more findings", onPress: () => showMore() }),
        ]));
      }
    }
    return ui.col({ w: "full", gap: 8 }, rows.filter(Boolean));
  }

  function suggestionCard(g, index) {
    const rows = [
      ui.box({ w: "full", h: 3, radius: 2, fill: SEVERITY_COLOR[g.severity] || "text-weaker" }),
      ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
        badge(SEVERITY_LABEL[g.severity] || "Unrated", SEVERITY_TONE[g.severity] || "neutral", { key: "suggestion-sev-" + index }),
        ui.text(CATEGORY_TAG[g.category] || "", { size: 10, weight: "semibold", color: "text-weaker", mono: true, dir: "ltr", shrink: false }),
        ui.text(g.title, { size: 13, weight: "semibold", color: "text-strong", grow: 1, wrap: true }),
      ]),
      txt(g.action, { size: 12, color: "text-base", selectable: true }),
    ];
    if (g.locations.length) {
      const shown = g.locations.slice(0, 4);
      const locText = shown.join("\n") + (g.locations.length > shown.length ? "\n+" + (g.locations.length - shown.length) + " more" : "");
      rows.push(kv("Where", locText, { mono: true }));
    }
    if (g.category === "dependency" && g.packageName) {
      rows.push(kv("Package", g.packageName + "@" + g.packageVersion + (g.fixedVersion ? " → " + g.fixedVersion : ""), { mono: true }));
    }
    if (g.advisories.length) rows.push(kv("Advisories", g.advisories.join(", "), { mono: true }));
    const unit = g.category === "dependency" ? (g.count === 1 ? " advisory" : " advisories") : (g.count === 1 ? " finding" : " findings");
    rows.push(ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
      ui.text(g.count + unit, { size: 11, color: "text-weaker", grow: 1 }),
      ui.button({
        key: "suggestion-open-" + index,
        text: "Show findings",
        variant: "ghost",
        size: "small",
        label: "Show findings for suggestion: " + g.title,
        onPress: () => switchTab(g.tab),
      }),
    ]));
    return ui.col({ key: "suggestion-" + index, w: "full", gap: 6, pad: 10, radius: 10, fill: "surface-1", border: "border-weak", borderWidth: 1 }, rows.filter(Boolean));
  }

  function suggestionsTab(scan) {
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    const groups = buildSuggestions(findings);
    const summary = scan.summary || {};
    const rows = [
      ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
        ui.text("Suggestions", { size: 15, weight: "bold", color: "text-strong", grow: 1 }),
        badge(groups.length ? groups.length + (groups.length === 1 ? " action" : " actions") : "Nothing to fix", groups.length ? "accent" : "success"),
      ]),
      txt("Grouped fixes derived from this scan's findings. Report-only: review each suggestion and apply changes yourself. Nothing is edited or patched automatically.", { size: 11, color: "text-weak" }),
    ];
    if (summary.incomplete) {
      rows.push(txt("This scan is partial: suggestions cover only the scanners that finished.", { size: 11, color: "status-warning" }));
    }
    if (!groups.length) {
      rows.push(card([
        ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
          badge("No suggestions", "success"),
        ]),
        txt("No findings in this scan, so there is nothing to act on.", { size: 12, color: "text-weak" }),
      ], { key: "suggestions-empty" }));
      return ui.col({ w: "full", gap: 8 }, rows);
    }
    if (scan.scope !== "full") {
      rows.push(txt("Code and secrets only. Dependencies were not checked in this scan.", { size: 11, color: "text-weak" }));
    }
    const limit = Math.max(SUGGESTION_PAGE, Number(state.suggestionLimit) || SUGGESTION_PAGE);
    const visible = groups.slice(0, limit);
    visible.forEach((g, i) => rows.push(suggestionCard(g, i)));
    if (groups.length > visible.length) {
      rows.push(ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
        ui.text("Showing " + visible.length + " of " + groups.length, { size: 11, color: "text-weak", grow: 1 }),
        ui.button({ key: "show-more-suggestions", text: "Show more", variant: "outline", size: "small", label: "Show more suggestions", onPress: () => showMoreSuggestions() }),
      ]));
    }
    return ui.col({ w: "full", gap: 8 }, rows.filter(Boolean));
  }

  // ---------- tools ----------
  function privacySection() {
    const lines = [
      "Local scope runs offline. Foxguard reads source files inside this workspace and Gitleaks scans the working tree for secrets. Neither this plugin nor its helper sends workspace data anywhere in Local mode.",
      "Full scope adds OSV-Scanner, which sends package names, versions and ecosystems to api.osv.dev. Source code and file contents are not sent.",
      "Secret values are redacted by Gitleaks (--redact=100) and stripped again by the helper. The panel never shows matched secret text; it shows the file, line, rule and a rotation reminder.",
      "Scanners run with this workspace as their working directory and honor their own configuration files, such as .foxguard.yml, .gitleaks.toml and .gitleaksignore.",
      "A compatible scanner already on PATH is used when its version matches the supported range; otherwise the pinned managed copy is used. Incompatible versions are rejected rather than run.",
      "Report-only: nothing is edited, auto-fixed, committed, ignored or suppressed. No baseline or history scan is performed.",
      "Each scanner has a time limit. Missing scanners, errors and timeouts mark the scan partial and withhold the score; they are never reported as clean. Up to 500 findings are listed.",
      "Scan results stay in memory for this window and are cleared when the workspace changes. Installed scanners and install manifests live in the plugin data folder: " + (dataDir() || "unavailable") + ".",
    ];
    const open = !!state.sections.privacy;
    return ui.collapsible({
      key: "security-privacy",
      w: "full",
      title: "Privacy & scope",
      open,
      onToggle: ev => toggleSection("privacy", !!(ev && ev.open)),
    }, open ? [
      ui.col({ w: "full", gap: 5, pad: 8 }, lines.map((line, i) =>
        ui.text(line, { key: "privacy-" + i, size: 11, color: "text-weak", wrap: true })
      )),
    ] : []);
  }

  function helperSection() {
    const open = !!state.sections.helper;
    const info = helperDiag.state === "error" ? { text: "Needs repair", variant: "danger" }
      : helperDiag.state === "node" ? { text: "Node fallback", variant: "warning" }
        : helperDiag.state === "runtime" ? { text: "Ready", variant: "success" }
          : { text: "Not checked", variant: "neutral" };
    const detail = helperDiag.state === "error"
      ? "The helper could not be prepared. Repair helper rewrites it directly with Node (for example when the plugin data quota is full) and rechecks scanners. Node.js must be installed and available on PATH."
      : helperDiag.state === "node"
        ? "The runtime refused to write the helper file (for example because the plugin data quota is full), so it was written directly with Node."
        : helperDiag.state === "runtime"
          ? "The helper file is written by the runtime."
          : "The helper has not been prepared yet.";
    return ui.collapsible({
      key: "security-helper",
      w: "full",
      title: "Troubleshooting & repair",
      open,
      onToggle: ev => toggleSection("helper", !!(ev && ev.open)),
    }, open ? [
      ui.col({ w: "full", gap: 6, pad: 8 }, [
        ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
          txt(detail, { size: 11, color: "text-weak", grow: 1 }),
          badge(info.text, info.variant),
        ]),
        helperDiag.path ? txt(helperDiag.path, { size: 10, color: "text-weak", mono: true, selectable: true, dir: "ltr" }) : null,
        helperDiag.error ? txt(helperDiag.error, { size: 11, color: "status-danger", selectable: true }) : null,
        ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
          ui.button({
            key: "helper-repair",
            text: state.checking ? "Repairing…" : "Repair helper",
            variant: "outline",
            size: "small",
            label: "Rewrite the helper file directly with Node and recheck scanners",
            loading: state.checking,
            disabled: state.checking,
            onPress: () => repairHelper(),
          }),
        ]),
      ].filter(Boolean)),
    ] : []);
  }

  function installConfirmation() {
    const plan = state.installPlan;
    if (!plan) return null;
    const ids = plan.toolId === "all" ? installableTools().map(t => t.id) : [plan.toolId];
    const chosen = ids.map(id => (state.tools || []).find(t => t.id === id)).filter(Boolean);
    if (!chosen.length) return null;
    const totalMB = chosen.reduce((sum, t) => sum + (Number(t.sizeMB) || 0), 0);
    const what = joinNames(chosen.map(t => t.name + " v" + t.pinnedVersion));
    return ui.col(
      { key: "install-confirm", w: "full", gap: 8, pad: 12, radius: 12, fill: "surface-1", border: "border-weak", borderWidth: 1 },
      [
        ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
          ui.text("Confirm download and install", { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
          badge("≈ " + fmtMB(totalMB) + " MB", "accent"),
        ]),
        txt("This downloads " + what + " from the official GitHub release. Each file is checked against the SHA-256 below before anything is installed. Nothing has been downloaded yet.", { size: 11, color: "text-weak" }),
        ...chosen.map(t => ui.col({ key: "confirm-" + t.id, w: "full", gap: 3 }, [
          ui.text(t.name + " v" + t.pinnedVersion + " · " + t.license + " · " + (t.sizeMB != null ? t.sizeMB + " MB" : "size n/a"), { size: 12, weight: "semibold", color: "text-strong", wrap: true }),
          ui.text(t.downloadUrl || "No pinned URL for this platform", { size: 10, color: "text-weak", mono: true, wrap: true, selectable: true, dir: "ltr" }),
          kv("Asset", t.assetFile || "—", { mono: true }),
          kv("SHA-256", t.sha256 || "—", { mono: true }),
        ])),
        kv("Installed to", (dataDir() || "plugin data folder") + "/security-tools/bin", { mono: true }),
        ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
          ui.button({
            key: "confirm-install",
            text: "Download & install",
            variant: "primary",
            label: "Download, verify and install " + what,
            disabled: !!state.installing || state.scanning,
            onPress: () => startInstall(),
          }),
          ui.button({
            key: "cancel-install",
            text: "Cancel",
            variant: "outline",
            label: "Cancel installation",
            disabled: !!state.installing,
            onPress: () => cancelInstall(),
          }),
        ]),
      ].filter(Boolean)
    );
  }

  function toolCard(t, busy) {
    const installable = t.platformSupported && !(t.status === "ready" && t.pinned);
    const rows = [
      ui.row({ w: "full", align: "center", gap: 6, wrap: true }, [
        ui.text(CATEGORY_TAG[t.category] || String(t.role || "").toUpperCase(), { size: 10, weight: "semibold", color: "text-weaker", mono: true, dir: "ltr", shrink: false }),
        ui.text(t.name + " v" + t.pinnedVersion, { size: 13, weight: "semibold", color: "text-strong", grow: 1, wrap: true }),
        badge(statusLabel(t), toolTone(t), { key: "status-" + t.id }),
      ]),
      txt(TOOL_BLURB[t.id] || "", { size: 11, color: "text-weak" }),
      ui.text(t.license + " · " + (t.sizeMB != null ? t.sizeMB + " MB" : "size n/a") + " · " + (t.network ? "online lookup" : "offline"), { size: 11, color: "text-weak", wrap: true }),
      txt(t.note || "", { size: 11, color: "text-weaker" }),
    ];
    if (t.status === "ready" && t.path) rows.push(kv("Path", t.path, { mono: true }));
    if (installable) {
      rows.push(ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
        ui.button({
          key: "install-" + t.id,
          text: "Install pinned",
          variant: "outline",
          size: "small",
          label: "Install pinned " + t.name + " v" + t.pinnedVersion + " (" + (t.sizeMB != null ? t.sizeMB + " MB" : "download") + ")",
          disabled: busy || !!state.installPlan || !!state.installing,
          onPress: () => planInstall(t.id),
        }),
      ]));
    } else if (!t.platformSupported) {
      rows.push(txt("No pinned " + t.name + " build exists for " + (t.platform || "this platform") + ". A compatible " + t.compatibility + " build on PATH is used when present.", { size: 11, color: "text-weaker" }));
    }
    return card(rows, { key: "tool-" + t.id });
  }

  function toolsTab() {
    const tools = state.tools || [];
    const installable = installableTools();
    const busy = !!state.installing || state.scanning;
    const rows = [];
    const recheck = ui.button({
      key: "tools-recheck",
      text: state.checking ? "Checking…" : "Recheck",
      variant: "outline",
      size: "small",
      label: "Recheck installed scanner status",
      loading: state.checking,
      disabled: state.checking || busy,
      onPress: () => loadStatus(state.root),
    });
    const installAll = installable.length >= 2 && !state.installPlan && !state.installing
      ? ui.button({
          key: "install-all",
          text: "Install all (" + fmtMB(installable.reduce((sum, t) => sum + (Number(t.sizeMB) || 0), 0)) + " MB)",
          variant: "outline",
          size: "small",
          label: "Review download and install all available scanners",
          disabled: busy,
          onPress: () => planInstall("all"),
        })
      : null;
    rows.push(ui.row({ w: "full", align: "center", gap: 8, wrap: true }, [
      ui.text("Scanners", { size: 13, weight: "semibold", color: "text-strong", grow: 1 }),
      ...(installAll ? [installAll] : []),
      recheck,
    ]));
    rows.push(txt("Each scanner is a single binary. Pinned versions are downloaded from GitHub only after you confirm and are verified against a built-in SHA-256 before use. Nothing is installed during a scan.", { size: 11, color: "text-weak" }));
    if (state.toolsError) rows.push(txt(state.toolsError, { color: "status-danger" }));
    if (state.installError) rows.push(txt(state.installError, { color: "status-danger" }));
    if (state.installNote) rows.push(txt(state.installNote, { color: "status-success" }));
    if (state.installing) {
      const ids = state.installing === "all" ? installable.map(t => t.id) : [state.installing];
      rows.push(card([
        ui.text("Installing " + joinNames(ids.map(toolName)) + "…", { size: 13, weight: "semibold", color: "text-strong" }),
        ui.progressBar({ key: "install-progress", w: "full", indeterminate: true, tone: "accent", height: 4 }),
        txt("Downloading, verifying SHA-256 and checking the version. A 50+ MB download can take a minute. The result appears here when it finishes.", { size: 11, color: "text-weak" }),
      ], { key: "installing" }));
    } else if (state.installPlan) {
      rows.push(installConfirmation());
    }
    if (!tools.length && !state.toolsError) {
      rows.push(ui.col({ w: "full", gap: 8, pad: 12 }, [
        ui.progressBar({ key: "tools-progress", w: "full", indeterminate: true, tone: "accent", height: 4 }),
        txt("Checking local scanners…", { size: 11, color: "text-weak" }),
      ]));
    }
    for (const t of tools) rows.push(toolCard(t, busy));
    rows.push(helperSection());
    rows.push(privacySection());
    return ui.col({ w: "full", gap: 8 }, rows.filter(Boolean));
  }

  // ---------- panel ----------
  function buildPanel(root) {
    const scan = state.scan && sameRoot(state.scan.workspace, root) ? state.scan : null;
    const tools = state.tools || [];
    const installable = tools.filter(t => t.platformSupported && !(t.status === "ready" && t.pinned)).length;
    const tab = TABS.includes(state.tab) ? state.tab : "overview";
    const summary = scan && scan.summary ? scan.summary : null;
    const byCat = summary ? (summary.byCategory || {}) : {};
    const total = summary ? (summary.total || 0) : 0;
    const suggestionCount = scan ? buildSuggestions(Array.isArray(scan.findings) ? scan.findings : []).length : 0;
    const rows = [headerBlock(root), staleBanner()];
    rows.push(ui.tabs({
      key: "security-tabs",
      w: "full",
      variant: "pill",
      size: "small",
      value: tab,
      items: [
        { id: "overview", label: scan ? "Overview · " + total : "Overview" },
        { id: "code", label: "Code" + (scan ? " (" + (byCat.sast || 0) + ")" : "") },
        { id: "secrets", label: "Secrets" + (scan ? " (" + (byCat.secret || 0) + ")" : "") },
        { id: "dependencies", label: "Deps" + (scan ? " (" + (byCat.dependency || 0) + ")" : "") },
        { id: "suggestions", label: "Suggestions" + (scan ? " (" + suggestionCount + ")" : "") },
        { id: "tools", label: installable ? "Tools (" + installable + " to install)" : "Tools" },
      ],
      onChange: ev => switchTab(ev && ev.value),
    }));
    if (tab === "tools") rows.push(toolsTab());
    else if (tab === "overview") rows.push(...overviewCards(root, scan));
    else if (!scan) rows.push(noScanTab(tab));
    else if (tab === "suggestions") rows.push(suggestionsTab(scan));
    else rows.push(findingsTab(scan, TAB_CATEGORY[tab]));
    return ui.col({ w: "full", h: "full", pad: 12, gap: 8, fill: "bg-base", scrollY: true }, rows.filter(Boolean));
  }

  function renderPanel(view) {
    const root = workspaceRoot();
    if (!sameRoot(root, state.root)) {
      state = freshState(root, state.scope);
    }
    if (root && !state.checking && !state.tools && !state.toolsError) {
      task.defer(() => {
        if (!state.checking && !state.tools && !state.toolsError && sameRoot(state.root, root)) loadStatus(root);
      });
    }
    return view.Memo("workspace-security-panel", panelVersion(), () => buildPanel(root));
  }

  // ---------- session header indicator ----------
  function headerIndicator(view) {
    const root = workspaceRoot();
    const scan = state.scan;
    if (!root || !scan || !sameRoot(scan.workspace, root)) return null;
    const summary = scan.summary || {};
    const sev = summary.bySeverity || {};
    const total = summary.total || 0;
    const incomplete = !!summary.incomplete;
    let text = "";
    let iconColor = "icon-weak";
    let help = "";
    if (incomplete) {
      text = total > 0 ? "Partial · " + worstSeverityText(sev) : "Partial";
      iconColor = "status-warning";
      help = "Workspace security: partial scan" + (total > 0 ? " · " + total + " finding" + (total === 1 ? "" : "s") + " so far" : "") + ". Open results";
    } else if (total === 0) {
      text = "Clean";
      iconColor = "status-success";
      help = "Workspace security: no findings in the scanned scope. Open results";
    } else {
      text = worstSeverityText(sev);
      const worst = worstSeverity(sev);
      iconColor = worst === "critical" || worst === "high" ? "status-danger" : worst === "medium" ? "status-warning" : "icon-weak";
      help = "Workspace security: " + total + " finding" + (total === 1 ? "" : "s") + ". Open results";
    }
    const key = "security-indicator:" + root + ":" + (scan.scanId || "") + ":" + changed.Version() + ":" + text;
    return view.Memo("security-indicator", key, () => ui.row({
      key: "security-indicator",
      role: "button",
      label: "Open Workspace Security results",
      help,
      align: "center",
      gap: 5,
      px: 7,
      py: 3,
      radius: 8,
      hover: "surface-hover",
      hoverTransition: "instant",
      onPress: () => Layout.OpenPanel("main"),
    }, [
      ui.icon("security", { size: 13, color: iconColor }),
      ui.text(text, { size: 11, color: "text-weak", mono: true, tabular: true, dir: "ltr", shrink: false }),
    ]));
  }

  // ---------- MCP tools (agent) ----------
  // These let the OpenCode agent read scanner status, run report-only scans and
  // pull findings and grouped suggestions for the active session workspace.
  // They never install, download, edit or suppress anything.
  const AGENT_FINDINGS_DEFAULT = 20;
  const AGENT_FINDINGS_MAX = 100;
  const AGENT_SUGGESTIONS_MAX = 40;
  const AGENT_TOP_FINDINGS = 8;
  const AGENT_LOCATIONS_MAX = 10;

  function agentWorkspace(context) {
    const targetSid = context && (context.targetSessionId || context.sessionId);
    if (targetSid && Sessions && typeof Sessions.Get === "function") {
      try {
        const session = Sessions.Get(targetSid);
        if (session && session.directory) return String(session.directory);
      } catch (_e) {
        // fall back to context.directory or the routed session
      }
    }
    if (context && context.directory) return String(context.directory);
    return workspaceRoot();
  }

  function requireAgentWorkspace(context) {
    const root = agentWorkspace(context);
    if (!root) throw new Error("No workspace folder is attached to this session. Open a project session first.");
    return root;
  }

  function agentScope(value) {
    if (value === undefined || value === null || value === "") return "local";
    if (value === "local" || value === "full") return value;
    throw new Error("Invalid scope '" + String(value) + "'. Use \"local\" (code and secrets, offline) or \"full\" (adds dependency advisories).");
  }

  function agentCategory(value) {
    if (value === undefined || value === null || value === "" || value === "all") return "all";
    if (value === "sast" || value === "code") return "sast";
    if (value === "secret" || value === "secrets") return "secret";
    if (value === "dependency" || value === "dependencies" || value === "deps") return "dependency";
    throw new Error("Invalid category '" + String(value) + "'. Use \"sast\", \"secret\" or \"dependency\".");
  }

  function agentSeverity(value) {
    if (value === undefined || value === null || value === "" || value === "all") return "all";
    if (SEVERITIES.includes(value)) return value;
    throw new Error("Invalid severity '" + String(value) + "'. Use one of: " + SEVERITIES.join(", ") + ".");
  }

  function agentLimit(value, fallback, max) {
    if (value === undefined || value === null || value === "") return fallback;
    const n = Number(value);
    if (!Number.isFinite(n) || n < 1) throw new Error("Invalid limit '" + String(value) + "'. Use a positive integer.");
    return Math.min(max, Math.floor(n));
  }

  // Allowlisted projection of a finding: only known, already-redacted fields.
  function agentFinding(f, detail) {
    const out = {
      id: String(f.id || ""),
      category: String(f.category || ""),
      severity: SEVERITIES.includes(f.severity) ? f.severity : "unknown",
      title: String(f.title || ""),
      tool: String(f.tool || ""),
      ruleId: String(f.ruleId || ""),
    };
    if (f.path) out.path = String(f.path);
    if (f.line != null) out.line = f.line;
    if (f.column != null) out.column = f.column;
    if (f.remediation) out.fix = String(f.remediation);
    if (f.category === "dependency" && f.package) {
      const p = f.package;
      out.package = {
        name: p.name || "",
        version: p.version || "",
        ecosystem: p.ecosystem || "",
        fixedVersion: p.fixedVersion || null,
        manifest: p.manifest || f.path || "",
      };
    }
    if (detail) {
      if (f.message) out.message = String(f.message);
      if (f.evidence && f.category !== "secret") out.evidence = String(f.evidence);
      if (Array.isArray(f.context) && f.context.length) {
        out.context = f.context.map(c => ({ label: String((c && c.label) || ""), text: String((c && c.text) || "") }));
      }
      if (f.details && f.details !== f.message) out.details = String(f.details);
      if (Array.isArray(f.cwe) && f.cwe.length) out.cwe = f.cwe.map(String);
      if (Array.isArray(f.aliases) && f.aliases.length) out.aliases = f.aliases.map(String);
      if (Array.isArray(f.references) && f.references.length) out.references = f.references.slice(0, 3).map(String);
      if (Number.isFinite(f.confidence)) out.confidence = f.confidence;
      if (Array.isArray(f.tags) && f.tags.length) out.tags = f.tags.map(String);
      if (f.severitySource) out.severitySource = String(f.severitySource);
    }
    return out;
  }

  function agentSuggestion(g) {
    const out = {
      severity: SEVERITIES.includes(g.severity) ? g.severity : "unknown",
      category: g.category,
      title: g.title,
      action: g.action,
      count: g.count,
      findingIds: g.findings.slice(0, 20),
      locations: g.locations.slice(0, AGENT_LOCATIONS_MAX),
    };
    if (g.locations.length > AGENT_LOCATIONS_MAX) out.moreLocations = g.locations.length - AGENT_LOCATIONS_MAX;
    if (g.category === "dependency") {
      out.package = g.packageName || "";
      out.version = g.packageVersion || "";
      out.fixedVersion = g.fixedVersion || null;
    }
    if (g.advisories.length) out.advisories = g.advisories.slice(0, 20);
    return out;
  }

  function agentSuggestions(scan) {
    const groups = buildSuggestions(Array.isArray(scan.findings) ? scan.findings : []);
    return { total: groups.length, items: groups.slice(0, AGENT_SUGGESTIONS_MAX).map(agentSuggestion) };
  }

  function agentScanResult(scan) {
    const summary = scan.summary || {};
    const posture = scan.posture || {};
    const findings = sortFindings((Array.isArray(scan.findings) ? scan.findings : []).filter(f => f && typeof f === "object"));
    const sug = agentSuggestions(scan);
    const out = {
      ok: true,
      workspace: scan.workspace || "",
      scope: scan.scope === "full" ? "full" : "local",
      scanId: scan.scanId || "",
      startedAt: scan.startedAt || "",
      endedAt: scan.endedAt || "",
      durationMs: Number.isFinite(scan.durationMs) ? scan.durationMs : null,
      posture: {
        complete: !!posture.complete && !summary.incomplete,
        score: posture.score != null ? posture.score : null,
        grade: posture.grade || null,
        status: posture.status || "incomplete",
        label: posture.label || "",
      },
      summary: {
        total: summary.total || 0,
        bySeverity: summary.bySeverity || {},
        byCategory: summary.byCategory || {},
        incomplete: !!summary.incomplete,
        truncated: !!summary.truncated,
      },
      tools: (Array.isArray(scan.tools) ? scan.tools : []).map(r => ({
        id: r.id,
        name: r.name,
        status: r.status,
        version: r.version || null,
        findingCount: r.findingCount || 0,
        error: r.error ? String(r.error).slice(0, 240) : null,
      })),
      suggestionCount: sug.total,
      suggestions: sug.items,
      suggestionsTruncated: sug.total > sug.items.length,
      topFindings: findings.slice(0, AGENT_TOP_FINDINGS).map(f => agentFinding(f, false)),
    };
    if (out.scope === "local") out.notChecked = ["dependency"];
    if (summary.incomplete) {
      out.note = "Scan is partial: at least one scanner did not finish, missing scanners are never treated as clean, and the score is withheld. Call workspace_security_findings for every finding that was reported.";
    } else if (sug.total > sug.items.length) {
      out.note = "Only the first " + sug.items.length + " of " + sug.total + " suggestions are listed. Call workspace_security_suggestions for more.";
    }
    return out;
  }

  // Keep the panel in sync when the agent scans the workspace the panel shows.
  function adoptAgentScan(data, root) {
    rememberScan(data);
    if (!state.root || state.scanning) return;
    if (!sameRoot(state.root, data.workspace || root)) return;
    state = {
      ...state,
      scan: data,
      scanError: "",
      expanded: {},
      limit: PAGE,
      suggestionLimit: SUGGESTION_PAGE,
      severity: "all",
    };
    changed.Fire();
  }

  async function agentScan(root, scope) {
    const timeout = scope === "full" ? 600 : 360;
    const { data } = await runCli(withDataDir(["scan", "--workspace", root, "--scope", scope]), timeout);
    if (!data || !data.ok) throw new Error((data && data.error) || "The scan helper returned no result.");
    if (!data.summary || !Array.isArray(data.findings)) throw new Error("The scan helper returned an unexpected result.");
    adoptAgentScan(data, root);
    return data;
  }

  // Reuse the last scan for this workspace unless refresh is requested or a
  // different scope is explicitly asked for. Only an explicit agent call scans.
  async function agentScanForRead(root, args) {
    const wanted = args.scope !== undefined && args.scope !== null && args.scope !== "" ? agentScope(args.scope) : "";
    const cached = cachedScan(root);
    if (args.refresh !== true && cached && (!wanted || cached.scope === wanted)) return { scan: cached, fromCache: true };
    const scope = wanted || (cached && cached.scope === "full" ? "full" : "local");
    const scan = await agentScan(root, scope);
    return { scan, fromCache: false };
  }

  function registerAgentTools() {
    if (typeof ctx.AddMcpTool !== "function") return;

    ctx.AddMcpTool({
      name: "workspace_security_status",
      description: "Report which pinned security scanners (Foxguard for code, Gitleaks for secrets, OSV-Scanner for dependencies) are installed for the Workspace Security plugin and whether local and full scans are ready. Read-only: never installs or downloads anything.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      async call() {
        const status = await fetchStatus();
        const tools = Array.isArray(status.tools) ? status.tools : [];
        const readyIds = tools.filter(t => t.status === "ready").map(t => t.id);
        const missingLocal = neededFor("local").filter(id => !readyIds.includes(id));
        const missingFull = neededFor("full").filter(id => !readyIds.includes(id));
        if (state.root) {
          state = { ...state, tools, toolsPlatform: status.platform || "", toolsError: "", checking: false };
          changed.Fire();
        }
        return {
          ok: true,
          platform: status.platform || "",
          tools: tools.map(t => ({
            id: t.id,
            name: t.name,
            role: t.role || "",
            category: t.category || "",
            status: t.status,
            pinned: !!t.pinned,
            pinnedVersion: t.pinnedVersion || "",
            installedVersion: t.installedVersion || null,
            platformSupported: !!t.platformSupported,
            network: !!t.network,
            license: t.license || "",
            sizeMB: t.sizeMB != null ? t.sizeMB : null,
            installable: !!t.platformSupported && !(t.status === "ready" && t.pinned),
          })),
          ready: { local: missingLocal.length === 0, full: missingFull.length === 0 },
          missing: { local: missingLocal, full: missingFull },
          note: "Agent tools never download or install scanners. The user can install pinned scanners from the Workspace Security panel (Tools tab) after explicit confirmation; a scan with missing scanners still runs the ready ones and is marked partial.",
        };
      },
    });

    ctx.AddMcpTool({
      name: "workspace_security_scan",
      description: "Run a report-only security scan of the current session workspace. scope \"local\" (default) runs Foxguard (SAST) and Gitleaks (secrets) offline; \"full\" also runs OSV-Scanner, which sends package names and versions to api.osv.dev (never source code). Returns posture (score is withheld when incomplete), per-scanner status, grouped fix suggestions and top findings. Never installs scanners and never edits, fixes or suppresses files. Secrets are always redacted. Results are reused by workspace_security_findings, workspace_security_suggestions and the Workspace Security panel.",
      inputSchema: {
        type: "object",
        properties: {
          scope: { type: "string", enum: ["local", "full"], description: "local (default): code and secrets, offline. full: adds dependency advisories via api.osv.dev." },
        },
        additionalProperties: false,
      },
      async call(args, context) {
        const root = requireAgentWorkspace(context);
        const scope = agentScope(args && args.scope);
        const scan = await agentScan(root, scope);
        return agentScanResult(scan);
      },
    });

    ctx.AddMcpTool({
      name: "workspace_security_findings",
      description: "List redacted findings from the latest Workspace Security scan of the current session workspace. Reuses the cached scan when it matches; otherwise runs a scan first (report-only, never installs or edits). Filter by category (sast, secret, dependency) and severity. Set details true for message, context, CWE, aliases, references and confidence; secret values are never included. Use workspace_security_suggestions for grouped fixes.",
      inputSchema: {
        type: "object",
        properties: {
          category: { type: "string", enum: ["sast", "secret", "dependency"], description: "Only return findings in this category (code, secrets or dependencies)." },
          severity: { type: "string", enum: ["critical", "high", "medium", "low", "unknown"], description: "Only return findings with this severity." },
          limit: { type: "integer", minimum: 1, maximum: AGENT_FINDINGS_MAX, description: "Maximum findings to return (default " + AGENT_FINDINGS_DEFAULT + ", max " + AGENT_FINDINGS_MAX + ")." },
          details: { type: "boolean", description: "Include message, context, CWE, aliases, references and confidence (default false). Secret values are never included." },
          scope: { type: "string", enum: ["local", "full"], description: "Scope to use only when a scan must be run (default local, or the cached scan's scope when refreshing). Ignored when a matching cached scan exists." },
          refresh: { type: "boolean", description: "Run a fresh scan instead of reusing the cached scan (default false)." },
        },
        additionalProperties: false,
      },
      async call(args, context) {
        const a = args && typeof args === "object" ? args : {};
        const root = requireAgentWorkspace(context);
        const category = agentCategory(a.category);
        const severity = agentSeverity(a.severity);
        const limit = agentLimit(a.limit, AGENT_FINDINGS_DEFAULT, AGENT_FINDINGS_MAX);
        const detail = a.details === true;
        const { scan, fromCache } = await agentScanForRead(root, a);
        const all = (Array.isArray(scan.findings) ? scan.findings : []).filter(f => f && typeof f === "object");
        const matched = sortFindings(all.filter(f =>
          (category === "all" || f.category === category) &&
          (severity === "all" || f.severity === severity)
        ));
        const items = matched.slice(0, limit).map(f => agentFinding(f, detail));
        const out = {
          ok: true,
          workspace: scan.workspace || root,
          scanId: scan.scanId || "",
          scope: scan.scope === "full" ? "full" : "local",
          fromCache,
          scannedAt: scan.endedAt || "",
          incomplete: !!(scan.summary && scan.summary.incomplete),
          total: scan.summary ? scan.summary.total || 0 : all.length,
          matched: matched.length,
          returned: items.length,
          findings: items,
        };
        if (out.scope === "local") out.notChecked = ["dependency"];
        if (matched.length > items.length) {
          out.note = "Showing " + items.length + " of " + matched.length + " matching findings. Raise limit (max " + AGENT_FINDINGS_MAX + ") or filter by category/severity.";
        }
        if (out.incomplete) out.partial = "This scan is partial: at least one scanner did not finish, so findings from it are missing. Missing scanners are never treated as clean.";
        return out;
      },
    });

    ctx.AddMcpTool({
      name: "workspace_security_suggestions",
      description: "Return grouped, prioritized fix suggestions derived from the latest Workspace Security scan of the current session workspace: secrets to rotate, packages to upgrade (with fixed versions and advisory IDs) and code rules with remediation and locations. Reuses the cached scan or runs one first (report-only). Advisory only: the plugin never edits, patches or commits anything.",
      inputSchema: {
        type: "object",
        properties: {
          limit: { type: "integer", minimum: 1, maximum: AGENT_FINDINGS_MAX, description: "Maximum suggestion groups to return (default " + AGENT_SUGGESTIONS_MAX + ", max " + AGENT_FINDINGS_MAX + ")." },
          scope: { type: "string", enum: ["local", "full"], description: "Scope to use only when a scan must be run (default local, or the cached scan's scope when refreshing). Ignored when a matching cached scan exists." },
          refresh: { type: "boolean", description: "Run a fresh scan instead of reusing the cached scan (default false)." },
        },
        additionalProperties: false,
      },
      async call(args, context) {
        const a = args && typeof args === "object" ? args : {};
        const root = requireAgentWorkspace(context);
        const limit = agentLimit(a.limit, AGENT_SUGGESTIONS_MAX, AGENT_FINDINGS_MAX);
        const { scan, fromCache } = await agentScanForRead(root, a);
        const groups = buildSuggestions(Array.isArray(scan.findings) ? scan.findings : []);
        const items = groups.slice(0, limit).map(agentSuggestion);
        const out = {
          ok: true,
          workspace: scan.workspace || root,
          scanId: scan.scanId || "",
          scope: scan.scope === "full" ? "full" : "local",
          fromCache,
          scannedAt: scan.endedAt || "",
          incomplete: !!(scan.summary && scan.summary.incomplete),
          total: groups.length,
          returned: items.length,
          suggestions: items,
          note: "Report-only: review each suggestion and apply the change yourself. Nothing is patched, suppressed or committed.",
        };
        if (out.scope === "local") out.notChecked = ["dependency"];
        if (out.incomplete) out.partial = "This scan is partial: suggestions cover only the scanners that finished.";
        if (groups.length > items.length) out.more = groups.length - items.length;
        return out;
      },
    });

    ctx.AddMcpTool({
      name: "workspace_security_open",
      description: "Open the Workspace Security panel in the OpenCode (Rune) side panel and focus a tab: overview, code, secrets, dependencies, suggestions or tools. Opening never scans. The tools tab only shows scanner status; installing scanners still requires explicit user confirmation in the panel.",
      inputSchema: {
        type: "object",
        properties: {
          tab: { type: "string", enum: TABS.slice(), description: "Tab to focus (default overview)." },
        },
        additionalProperties: false,
      },
      async call(args) {
        const a = args && typeof args === "object" ? args : {};
        let tab = "overview";
        if (a.tab !== undefined && a.tab !== null && a.tab !== "") {
          if (!TABS.includes(a.tab)) throw new Error("Invalid tab '" + String(a.tab) + "'. Use one of: " + TABS.join(", ") + ".");
          tab = a.tab;
        }
        const root = workspaceRoot();
        if (!sameRoot(root, state.root)) state = freshState(root, state.scope);
        state = { ...state, tab };
        changed.Fire();
        Layout.OpenPanel("main");
        return { ok: true, opened: true, tab, workspace: root };
      },
    });
  }

  // ---------- contributions ----------
  ctx.AddCommand({
    id: "open",
    title: "Workspace Security: scan workspace",
    description: "Open the workspace security panel",
    slash: { name: "security" },
    run: () => Layout.OpenPanel("main"),
  });

  ctx.AddSlot({
    id: "security-indicator",
    at: "session.header",
    order: 12,
    render: (view, props) => headerIndicator(view, props),
  });

  ctx.AddPanel({
    id: "main",
    title: "Workspace Security",
    description: "Scan code, secrets and dependencies with pinned, verified scanners",
    icon: "security",
    order: 18,
    wide: true,
    width: 560,
    mobile: { title: "Security", order: 52, kind: "tab", icon: "security" },
    onFocus: () => {
      const root = workspaceRoot();
      if (!sameRoot(root, state.root)) {
        state = freshState(root, state.scope);
        changed.Fire();
      }
      if (root && !state.checking && !state.tools) loadStatus(root);
    },
    render: (view) => renderPanel(view),
  });

  registerAgentTools();
});
