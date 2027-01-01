// Workspace Security helper.
//
// Wraps three pinned, single-binary scanners for the OpenCode plugin:
//   foxguard      SAST (offline)
//   gitleaks      secrets (offline, redacted at the scanner)
//   osv-scanner   dependency advisories (online lookup to api.osv.dev)
//
// The helper never installs anything during a scan and never writes inside the
// scanned workspace. JSON goes to stdout; diagnostics go to stderr.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";

export const SCHEMA_VERSION = 1;
export const PLUGIN_VERSION = "0.1.0";
export const TOOL_IDS = ["foxguard", "gitleaks", "osv-scanner"];
export const SEVERITIES = ["critical", "high", "medium", "low", "unknown"];
export const SEVERITY_WEIGHTS = { critical: 25, high: 12, medium: 4, low: 1, unknown: 4 };
export const MAX_FINDINGS = 500;
export const MAX_DETAILS = 4000;
export const MAX_EVIDENCE = 2000;
export const SCAN_TIMEOUTS_MS = { foxguard: 180000, gitleaks: 120000, "osv-scanner": 180000 };
const DOWNLOAD_TIMEOUT_MS = 300000;
const VERSION_TIMEOUT_MS = 10000;
const MAX_BUFFER = 32 * 1024 * 1024;

function tool(id, extra) {
  return {
    id,
    network: false,
    versionArgs: ["--version"],
    ...extra,
  };
}

export const TOOLS = {
  foxguard: tool("foxguard", {
    name: "Foxguard",
    role: "SAST",
    category: "sast",
    license: "Apache-2.0",
    repo: "0sec-labs/foxguard",
    version: "0.14.2",
    tag: "v0.14.2",
    network: false,
    compatibility: "0.14.x",
    assets: {
      "win32-x64": { file: "foxguard-windows-x86_64.exe", kind: "raw", sha256: "83b1512b6e22463055cf45d16620578ac41f02a090f912069d9d4223ae517949", sizeMB: 53.3 },
      "linux-x64": { file: "foxguard-linux-x86_64", kind: "raw", sha256: "6996b73f5bd60eaa173908e585808a4df63595e09be34b1d7a5a70457a0ebec8", sizeMB: 57.8 },
      "linux-arm64": { file: "foxguard-linux-aarch64", kind: "raw", sha256: "db6df4e455740488efef3be01df2217f825e0878ff1e4288e945db2133cabb7c", sizeMB: 55.2 },
      "darwin-x64": { file: "foxguard-macos-x86_64", kind: "raw", sha256: "9ca2576794fdf9bcdece6c034e4bc8f83d84eef6a66f53ed0ef1d108a9bf4104", sizeMB: 55.6 },
      "darwin-arm64": { file: "foxguard-macos-aarch64", kind: "raw", sha256: "d81086ad96f46e07c863f33b64be1c5e14013d92f8e3344c6f17a23d8f34772f", sizeMB: 54.3 },
    },
  }),
  gitleaks: tool("gitleaks", {
    name: "Gitleaks",
    role: "Secrets",
    category: "secret",
    license: "MIT",
    repo: "gitleaks/gitleaks",
    version: "8.30.1",
    tag: "v8.30.1",
    network: false,
    compatibility: "8.x",
    versionArgs: ["version"],
    archives: {
      "win32-x64": { file: "gitleaks_8.30.1_windows_x64.zip", kind: "zip", entry: "gitleaks.exe", sha256: "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e", sizeMB: 8.0 },
      "win32-arm64": { file: "gitleaks_8.30.1_windows_arm64.zip", kind: "zip", entry: "gitleaks.exe", sha256: "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f", sizeMB: 7.3 },
      "linux-x64": { file: "gitleaks_8.30.1_linux_x64.tar.gz", kind: "tar.gz", entry: "gitleaks", sha256: "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb", sizeMB: 7.8 },
      "linux-arm64": { file: "gitleaks_8.30.1_linux_arm64.tar.gz", kind: "tar.gz", entry: "gitleaks", sha256: "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080", sizeMB: 7.2 },
      "darwin-x64": { file: "gitleaks_8.30.1_darwin_x64.tar.gz", kind: "tar.gz", entry: "gitleaks", sha256: "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709", sizeMB: 8.0 },
      "darwin-arm64": { file: "gitleaks_8.30.1_darwin_arm64.tar.gz", kind: "tar.gz", entry: "gitleaks", sha256: "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5", sizeMB: 7.5 },
    },
  }),
  "osv-scanner": tool("osv-scanner", {
    name: "OSV-Scanner",
    role: "Dependencies",
    category: "dependency",
    license: "Apache-2.0",
    repo: "google/osv-scanner",
    version: "2.8.1",
    tag: "v2.8.1",
    network: true,
    compatibility: "2.x",
    assets: {
      "win32-x64": { file: "osv-scanner_windows_amd64.exe", kind: "raw", sha256: "aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af", sizeMB: 61.2 },
      "win32-arm64": { file: "osv-scanner_windows_arm64.exe", kind: "raw", sha256: "b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9", sizeMB: 56.4 },
      "linux-x64": { file: "osv-scanner_linux_amd64", kind: "raw", sha256: "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f", sizeMB: 60.0 },
      "linux-arm64": { file: "osv-scanner_linux_arm64", kind: "raw", sha256: "883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc", sizeMB: 55.9 },
      "darwin-x64": { file: "osv-scanner_darwin_amd64", kind: "raw", sha256: "a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45", sizeMB: 61.3 },
      "darwin-arm64": { file: "osv-scanner_darwin_arm64", kind: "raw", sha256: "93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5", sizeMB: 57.6 },
    },
  }),
};

function toolAssets(t) {
  return t.assets || t.archives || {};
}

export function platformKey(platform = process.platform, arch = process.arch) {
  return `${platform}-${arch}`;
}

export function assetFor(toolId, platform = process.platform, arch = process.arch) {
  const t = TOOLS[toolId];
  if (!t) return null;
  const asset = toolAssets(t)[platformKey(platform, arch)];
  if (!asset) return null;
  return { ...asset, url: `https://github.com/${t.repo}/releases/download/${t.tag}/${asset.file}`, platform: platformKey(platform, arch) };
}

export function executableName(toolId, platform = process.platform) {
  return platform === "win32" ? `${toolId}.exe` : toolId;
}

export function securityRoot(dataDir) {
  return path.join(path.resolve(dataDir), "security-tools");
}

export function managedToolDir(dataDir, toolId, version, platform = process.platform, arch = process.arch) {
  return path.join(securityRoot(dataDir), "bin", toolId, version, platformKey(platform, arch));
}

export function managedBinaryPath(dataDir, toolId, version, platform = process.platform, arch = process.arch) {
  return path.join(managedToolDir(dataDir, toolId, version, platform, arch), executableName(toolId, platform));
}

// ---------- versions ----------

export function extractVersions(text) {
  const out = [];
  const re = /(?<![\d.])v?(\d+)\.(\d+)(?:\.(\d+))?(?![\d.])/g;
  let m;
  while ((m = re.exec(String(text || "")))) {
    const major = Number(m[1]);
    const minor = Number(m[2]);
    const patch = m[3] === undefined ? null : Number(m[3]);
    out.push({ major, minor, patch, version: major + "." + minor + (patch === null ? "" : "." + patch) });
  }
  return out;
}

export function parseVersion(text) {
  return extractVersions(text)[0] || null;
}

export function isCompatible(toolId, version) {
  if (!version) return false;
  if (toolId === "foxguard") return version.major === 0 && version.minor === 14;
  if (toolId === "gitleaks") return version.major === 8;
  if (toolId === "osv-scanner") return version.major === 2;
  return false;
}

export function pickVersion(text, toolId) {
  const pinned = TOOLS[toolId]?.version;
  const versions = extractVersions(text);
  return (
    versions.find(v => v.version === pinned) ||
    versions.find(v => isCompatible(toolId, v)) ||
    versions[0] ||
    null
  );
}

// ---------- process helpers ----------

export function minimalEnv(extra) {
  const source = process.env;
  const keys = ["PATH", "Path", "SYSTEMROOT", "SystemRoot", "COMSPEC", "HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL"];
  const env = {};
  for (const key of keys) {
    if (source[key] !== undefined) env[key] = source[key];
  }
  env.NO_COLOR = "1";
  env.TERM = "dumb";
  return Object.assign(env, extra || {});
}

export function runProcess(program, args, options = {}) {
  return spawnSync(program, args, {
    encoding: "utf8",
    timeout: options.timeout,
    cwd: options.cwd,
    env: options.env || minimalEnv(),
    windowsHide: true,
    maxBuffer: options.maxBuffer || MAX_BUFFER,
    shell: false,
  });
}

export function failureText(res) {
  if (!res) return "no process result";
  const err = res.error;
  if (err) {
    if (err.code === "ETIMEDOUT") return "timed out";
    if (err.code === "ENOENT") return "executable not found";
    return String(err.message || err.code || err);
  }
  const lines = String(res.stderr || "")
    .replace(/<[^>]*>/g, "\n")
    .replace(/&[a-z#0-9]+;/gi, " ")
    .split(/\r?\n/)
    .map(line => line.replace(/\s+/g, " ").trim())
    .filter(Boolean);
  const detail = lines.length ? lines[lines.length - 1] : "";
  return "exit " + (res.status === null || res.status === undefined ? "?" : res.status) + (detail ? ": " + detail.slice(0, 240) : "");
}

export function parseJsonLoose(text) {
  const raw = String(text || "").replace(/^\uFEFF/, "").trim();
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch (_e) {
    const start = raw.indexOf("{");
    const end = raw.lastIndexOf("}");
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(raw.slice(start, end + 1));
      } catch (_e2) {
        return null;
      }
    }
    return null;
  }
}

export function findOnPath(toolId, platform, env = process.env) {
  const pathValue = env.PATH || env.Path || "";
  const dirs = String(pathValue).split(path.delimiter).map(s => s.trim().replace(/^"|"$/g, "")).filter(Boolean);
  const names = platform === "win32"
    ? [executableName(toolId, platform), `${toolId}.cmd`, `${toolId}.bat`]
    : [executableName(toolId, platform)];
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        if (fs.statSync(candidate).isFile()) return candidate;
      } catch (_e) {
        // keep looking
      }
    }
  }
  return null;
}

function probeVersion(runImpl, program, t, cwd) {
  let res;
  try {
    res = runImpl(program, t.versionArgs, {
      cwd,
      timeout: VERSION_TIMEOUT_MS,
      env: minimalEnv(),
      windowsHide: true,
      maxBuffer: 1024 * 1024,
    });
  } catch (e) {
    return { ok: false, error: String((e && e.message) || e) };
  }
  if (!res || res.error || (res.status !== 0 && res.status !== undefined && res.status !== null)) {
    return { ok: false, error: failureText(res) };
  }
  const output = `${res.stdout || ""}\n${res.stderr || ""}`;
  const version = pickVersion(output, t.id);
  if (!version) return { ok: false, error: "could not read a version from " + t.name };
  return { ok: true, version, output: output.trim().slice(0, 200) };
}

// ---------- status ----------

export function getStatuses(options = {}) {
  const dataDir = path.resolve(options.dataDir || defaultDataDir());
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const runImpl = options.runImpl || runProcess;
  const lookup = options.lookupPath || findOnPath;
  const tools = TOOL_IDS.map(id => toolStatus(TOOLS[id], { dataDir, platform, arch, runImpl, lookup }));
  return {
    ok: true,
    schemaVersion: SCHEMA_VERSION,
    pluginVersion: PLUGIN_VERSION,
    platform: platformKey(platform, arch),
    dataDir,
    securityRoot: securityRoot(dataDir),
    tools,
    checkedAt: new Date().toISOString(),
  };
}

function toolStatus(t, ctx) {
  const { dataDir, platform, arch, runImpl, lookup } = ctx;
  const asset = assetFor(t.id, platform, arch);
  const base = {
    id: t.id,
    name: t.name,
    role: t.role,
    category: t.category,
    license: t.license,
    compatibility: t.compatibility,
    network: t.network,
    sizeMB: asset ? asset.sizeMB : t.sizeMB || null,
    pinnedVersion: t.version,
    version: t.version,
    platformSupported: !!asset,
    downloadUrl: asset ? asset.url : null,
    sha256: asset ? asset.sha256 : null,
    assetFile: asset ? asset.file : null,
    platform: platformKey(platform, arch),
    timeoutMs: SCAN_TIMEOUTS_MS[t.id],
    status: "missing",
    available: false,
    source: "none",
    path: null,
    installedVersion: null,
    managedDir: null,
    note: "",
  };

  const exe = managedBinaryPath(dataDir, t.id, t.version, platform, arch);
  const dir = managedToolDir(dataDir, t.id, t.version, platform, arch);
  base.managedDir = dir;
  let managedError = "";
  let managedCandidate = null;
  try {
    const manifest = JSON.parse(fs.readFileSync(path.join(dir, "installed.json"), "utf8"));
    const stat = fs.statSync(exe);
    if (
      manifest &&
      manifest.tool === t.id &&
      manifest.version === t.version &&
      asset &&
      manifest.sha256 === asset.sha256 &&
      stat.isFile()
    ) {
      managedCandidate = { path: exe, manifest };
    }
  } catch (_e) {
    // no managed install for this version/platform
  }

  if (managedCandidate) {
    const probe = probeVersion(runImpl, managedCandidate.path, t, dir);
    if (probe.ok && probe.version.version === t.version) {
      return {
        ...base,
        status: "ready",
        available: true,
        source: "managed",
        path: managedCandidate.path,
        installedVersion: probe.version.version,
        pinned: true,
        note: "Managed install · pinned v" + t.version + " · verified SHA-256 at install",
      };
    }
    managedError = "Managed " + t.name + " failed its version check (" + (probe.ok ? probe.version.version : probe.error) + "). Reinstall pinned v" + t.version + ".";
  }

  let pathCandidate = null;
  try {
    pathCandidate = lookup(t.id, platform, process.env);
  } catch (_e) {
    pathCandidate = null;
  }

  if (pathCandidate) {
    const probe = probeVersion(runImpl, pathCandidate, t, dataDir);
    if (probe.ok) {
      const v = probe.version;
      if (isCompatible(t.id, v)) {
        const exact = v.version === t.version;
        return {
          ...base,
          status: "ready",
          available: true,
          source: "path",
          path: pathCandidate,
          installedVersion: v.version,
          pinned: exact,
          note: exact
            ? "System install · v" + v.version + " (matches the pinned version)"
            : "System install · v" + v.version + " · pinned v" + t.version + " is recommended for this plugin",
        };
      }
      return {
        ...base,
        status: "incompatible",
        available: false,
        source: "path",
        path: pathCandidate,
        installedVersion: v.version,
        note: (managedError ? managedError + " " : "") + "System " + t.name + " v" + v.version + " is not supported. This plugin expects " + t.compatibility + " (pinned v" + t.version + ").",
      };
    }
    if (managedError) {
      return { ...base, status: "error", available: false, source: "managed", path: managedCandidate.path, note: managedError };
    }
    if (!asset) {
      return {
        ...base,
        status: "unsupported",
        available: false,
        source: "path",
        path: pathCandidate,
        note: "No pinned " + t.name + " binary exists for " + platformKey(platform, arch) + ", and the system copy could not be version-checked (" + probe.error + ").",
      };
    }
    return {
      ...base,
      status: "incompatible",
      available: false,
      source: "path",
      path: pathCandidate,
      note: "Could not read the system " + t.name + " version (" + probe.error + "). Install pinned v" + t.version + " instead.",
    };
  }

  if (managedError) {
    return { ...base, status: "error", available: false, source: "managed", path: managedCandidate.path, note: managedError };
  }
  if (!asset) {
    return {
      ...base,
      status: "unsupported",
      available: false,
      source: "none",
      note: "No pinned " + t.name + " binary exists for " + platformKey(platform, arch) + ". Put a compatible " + t.compatibility + " build on PATH to use it.",
    };
  }
  return {
    ...base,
    status: "missing",
    available: false,
    source: "none",
    note: "Not installed. Install pinned v" + t.version + " (" + (asset.sizeMB || "?") + " MB) or put a compatible " + t.compatibility + " build on PATH.",
  };
}

// ---------- download / install ----------

export function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

export function verifyChecksum(buffer, expected) {
  return typeof expected === "string" && expected.length > 0 && sha256Hex(buffer) === expected.toLowerCase();
}

export function validateArchiveEntries(names) {
  for (const raw of names) {
    const name = String(raw || "").replace(/\\/g, "/").trim();
    if (!name || name === "." || name === "./") continue;
    if (name.startsWith("/") || /^[A-Za-z]:/.test(name) || name.split("/").includes("..")) {
      throw new Error("Archive contains an unsafe path: " + String(raw).slice(0, 120));
    }
  }
  return true;
}

async function downloadBuffer(url, fetchImpl, timeoutMs = DOWNLOAD_TIMEOUT_MS) {
  if (typeof fetchImpl !== "function") throw new Error("No fetch implementation is available for downloads.");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (timer.unref) timer.unref();
  try {
    const res = await fetchImpl(url, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "opencode-workspace-security/" + PLUGIN_VERSION },
    });
    if (!res || !res.ok) {
      throw new Error("Download failed (" + (res && res.status ? res.status : "no response") + ") for " + url);
    }
    const buffer = Buffer.from(await res.arrayBuffer());
    return buffer;
  } catch (e) {
    if (e && e.name === "AbortError") throw new Error("Download timed out after " + Math.round(timeoutMs / 1000) + " seconds.");
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

export function extractWithTar({ archivePath, asset, stagingDir, runImpl }) {
  const list = runImpl("tar", ["-tf", archivePath], { timeout: 60000, env: minimalEnv(), windowsHide: true, maxBuffer: MAX_BUFFER });
  if (!list || list.error || list.status !== 0) return false;
  const names = String(list.stdout || "").split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  validateArchiveEntries(names);
  const match = names.find(n => {
    const norm = n.replace(/\\/g, "/").replace(/^\.\//, "");
    return norm === asset.entry || norm.endsWith("/" + asset.entry);
  });
  if (!match) throw new Error("Archive does not contain the expected entry " + asset.entry + ".");
  const args = asset.kind === "zip"
    ? ["-xf", archivePath, "-C", stagingDir, match]
    : ["-xzf", archivePath, "-C", stagingDir, match];
  const res = runImpl("tar", args, { timeout: 120000, env: minimalEnv(), windowsHide: true, maxBuffer: MAX_BUFFER });
  if (!res || res.error || res.status !== 0) {
    throw new Error("Could not extract " + asset.file + ": " + failureText(res));
  }
  const expected = path.resolve(stagingDir, asset.entry);
  const root = path.resolve(stagingDir);
  if (!expected.startsWith(root + path.sep)) throw new Error("Extracted entry is outside the staging folder.");
  if (!fs.existsSync(expected) || !fs.statSync(expected).isFile()) {
    const nested = path.join(stagingDir, match.replace(/^\.\//, ""));
    if (fs.existsSync(nested) && fs.statSync(nested).isFile()) return nested;
    throw new Error("Extracted archive does not contain " + asset.entry + ".");
  }
  return expected;
}

export async function installTool(options = {}) {
  const dataDir = path.resolve(options.dataDir || defaultDataDir());
  const toolId = options.toolId;
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const runImpl = options.runImpl || runProcess;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const t = TOOLS[toolId];
  if (!t) return { ok: false, code: "unknown_tool", error: "Unknown scanner: " + toolId };
  const asset = assetFor(toolId, platform, arch);
  if (!asset) {
    return {
      ok: false,
      code: "unsupported",
      error: "No pinned " + t.name + " binary is available for " + platformKey(platform, arch) + ". Use a compatible " + t.compatibility + " build on PATH.",
    };
  }

  const root = securityRoot(dataDir);
  const tmpDir = path.join(root, "tmp", "install-" + toolId + "-" + randomUUID().slice(0, 8));
  const stagingDir = path.join(tmpDir, "stage");
  try {
    fs.mkdirSync(stagingDir, { recursive: true });
    let buffer;
    try {
      buffer = await downloadBuffer(asset.url, fetchImpl, options.timeoutMs || DOWNLOAD_TIMEOUT_MS);
    } catch (e) {
      return { ok: false, code: "download_failed", error: "Download failed for " + t.name + ": " + String((e && e.message) || e) };
    }
    if (buffer.length > 300 * 1024 * 1024) {
      return { ok: false, code: "download_failed", error: "Downloaded file for " + t.name + " is unexpectedly large." };
    }
    if (!verifyChecksum(buffer, asset.sha256)) {
      return {
        ok: false,
        code: "checksum_mismatch",
        error: "Checksum mismatch for " + asset.file + ": the download does not match the pinned SHA-256. Nothing was installed.",
      };
    }

    const archivePath = path.join(tmpDir, asset.file);
    fs.writeFileSync(archivePath, buffer);
    let stagedBinary;
    if (asset.kind === "raw") {
      stagedBinary = path.join(stagingDir, executableName(toolId, platform));
      fs.writeFileSync(stagedBinary, buffer);
    } else {
      try {
        stagedBinary = extractWithTar({ archivePath, asset, stagingDir, runImpl });
      } catch (e) {
        if (platform === "win32" && asset.kind === "zip") {
          const ps = runImpl("powershell.exe", [
            "-NoProfile", "-NonInteractive", "-Command",
            "Expand-Archive -LiteralPath '" + archivePath.replace(/'/g, "''") + "' -DestinationPath '" + stagingDir.replace(/'/g, "''") + "' -Force",
          ], { timeout: 120000, env: minimalEnv(), windowsHide: true, maxBuffer: MAX_BUFFER });
          if (ps && !ps.error && ps.status === 0) {
            const expected = path.resolve(stagingDir, asset.entry);
            const rootResolved = path.resolve(stagingDir);
            if (expected.startsWith(rootResolved + path.sep) && fs.existsSync(expected) && fs.statSync(expected).isFile()) {
              stagedBinary = expected;
            }
          }
        }
        if (!stagedBinary) {
          const message = String((e && e.message) || e);
          return {
            ok: false,
            code: "extract_failed",
            error: "Could not extract " + asset.file + " (" + message + "). Install tar (bsdtar) or install " + t.name + " manually and put it on PATH.",
          };
        }
      }
      if (stagedBinary === null) stagedBinary = undefined;
    }
    if (!stagedBinary || !fs.existsSync(stagedBinary) || !fs.statSync(stagedBinary).isFile()) {
      return { ok: false, code: "extract_failed", error: "The downloaded archive did not contain " + asset.entry + "." };
    }
    if (platform !== "win32") {
      try { fs.chmodSync(stagedBinary, 0o755); } catch (_e) { /* best effort */ }
    }

    const probe = probeVersion(runImpl, stagedBinary, t, stagingDir);
    if (!probe.ok || probe.version.version !== t.version) {
      return {
        ok: false,
        code: "verify_failed",
        error: "Downloaded " + t.name + " did not report pinned version v" + t.version + " (" + (probe.ok ? "reported v" + probe.version.version : probe.error) + "). Nothing was installed.",
      };
    }

    const destDir = managedToolDir(dataDir, toolId, t.version, platform, arch);
    fs.mkdirSync(destDir, { recursive: true });
    const destExe = path.join(destDir, executableName(toolId, platform));
    const pending = destExe + ".new-" + randomUUID().slice(0, 8);
    fs.copyFileSync(stagedBinary, pending);
    if (platform !== "win32") {
      try { fs.chmodSync(pending, 0o755); } catch (_e) { /* best effort */ }
    }
    fs.rmSync(destExe, { force: true });
    fs.renameSync(pending, destExe);
    const manifest = {
      schemaVersion: 1,
      tool: toolId,
      version: t.version,
      asset: asset.file,
      url: asset.url,
      sha256: asset.sha256,
      platform: platformKey(platform, arch),
      installedAt: new Date().toISOString(),
    };
    fs.writeFileSync(path.join(destDir, "installed.json"), JSON.stringify(manifest, null, 2));
    return { ok: true, toolId, version: t.version, path: destExe, manifest };
  } catch (e) {
    return { ok: false, code: "install_failed", error: "Installation failed for " + t.name + ": " + String((e && e.message) || e) };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_e) { /* best effort */ }
  }
}

// ---------- normalization ----------

export function stableId(parts) {
  return createHash("sha256").update(parts.map(p => String(p == null ? "" : p)).join("|")).digest("hex").slice(0, 16);
}

export function toPosix(value) {
  return String(value == null ? "" : value).replace(/\\/g, "/");
}

export function relativePath(rawPath, workspace) {
  let value = toPosix(rawPath).replace(/^\.\//, "");
  if (!value) return "";
  if (path.isAbsolute(String(rawPath)) || /^[A-Za-z]:[\\/]/.test(String(rawPath))) {
    const ws = path.resolve(workspace);
    const abs = path.resolve(String(rawPath));
    let rel = toPosix(path.relative(ws, abs));
    if (!rel.startsWith("../") && rel !== "..") value = rel;
  }
  return value.replace(/^\.\//, "");
}

function positiveInt(value) {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : null;
}

function truncateText(value, max) {
  const text = String(value == null ? "" : value);
  return text.length > max ? text.slice(0, max) + "…" : text;
}

function normalizeText(value) {
  return String(value == null ? "" : value).replace(/\s+/g, " ").trim();
}

export function normalizeSeverity(value) {
  const v = String(value == null ? "" : value).trim().toLowerCase();
  if (v === "critical") return "critical";
  if (v === "high") return "high";
  if (v === "medium" || v === "moderate") return "medium";
  if (v === "low" || v === "info" || v === "informational" || v === "minimal") return "low";
  return "unknown";
}

const SECRET_LIKE = /(secret|credential|api[_-]?key|access[_-]?key|private[_-]?key|token|password|passwd|passphrase|auth)/i;

function looksSecretLike(finding) {
  const haystack = [
    finding && finding.rule_id,
    finding && finding.description,
    Array.isArray(finding && finding.tags) ? finding.tags.join(" ") : "",
  ].join(" ");
  return SECRET_LIKE.test(haystack);
}

export function normalizeFoxguard(raw, options = {}) {
  const workspace = options.workspace || process.cwd();
  const list = Array.isArray(raw)
    ? raw
    : raw && Array.isArray(raw.findings)
      ? raw.findings
      : null;
  if (!list) throw new Error("Unrecognized Foxguard report: expected a findings array.");
  const out = [];
  for (const f of list) {
    if (!f || typeof f !== "object") continue;
    const ruleId = normalizeText(f.rule_id) || "foxguard";
    const description = normalizeText(f.description) || ruleId;
    const file = relativePath(f.file || "", workspace);
    const line = positiveInt(f.line);
    const column = positiveInt(f.column);
    const tags = Array.isArray(f.tags) ? f.tags.map(String).slice(0, 12) : [];
    const cwe = f.cwe ? [String(f.cwe)] : [];
    const secretLike = looksSecretLike(f);
    const finding = {
      id: stableId(["sast", "foxguard", ruleId, file, line || "", column || "", secretLike ? "" : f.snippet || ""]),
      category: "sast",
      severity: normalizeSeverity(f.severity),
      tool: "foxguard",
      ruleId,
      title: description,
      message: description,
      path: file,
      line,
      column,
      endLine: positiveInt(f.end_line),
      cwe,
      tags,
      severitySource: "Foxguard rule severity",
    };
    if (Number.isFinite(Number(f.confidence))) finding.confidence = Math.max(0, Math.min(1, Number(f.confidence)));
    if (f.fix_suggestion) finding.remediation = truncateText(normalizeText(f.fix_suggestion), MAX_DETAILS);
    if (secretLike) {
      finding.evidenceNote = "Snippet and dataflow details are hidden because this rule may involve credentials. Open the file locally at this location.";
    } else {
      if (f.snippet) finding.evidence = truncateText(String(f.snippet), MAX_EVIDENCE);
      const context = [];
      if (f.source_line || f.source_description) {
        context.push({ label: "Source", text: [f.source_description, f.source_line ? "line " + f.source_line : ""].filter(Boolean).join(" · ") });
      }
      if (f.sink_line || f.sink_description) {
        context.push({ label: "Sink", text: [f.sink_description, f.sink_line ? "line " + f.sink_line : ""].filter(Boolean).join(" · ") });
      }
      if (context.length) finding.context = context;
    }
    out.push(finding);
  }
  return out;
}

export function normalizeGitleaks(raw, options = {}) {
  const workspace = options.workspace || process.cwd();
  if (raw === null || raw === undefined) throw new Error("Unrecognized Gitleaks report: expected a JSON array.");
  if (!Array.isArray(raw)) throw new Error("Unrecognized Gitleaks report: expected a JSON array.");
  const out = [];
  for (const f of raw) {
    if (!f || typeof f !== "object") continue;
    const ruleId = normalizeText(f.RuleID) || "gitleaks";
    const file = relativePath(f.File || "", workspace);
    const line = positiveInt(f.StartLine);
    const column = positiveInt(f.StartColumn);
    const title = normalizeText(f.Description) || ("Potential secret detected by rule " + ruleId);
    const finding = {
      id: stableId(["secret", "gitleaks", ruleId, file, line || "", column || "", f.Fingerprint || "", f.StartLine || "", f.EndLine || ""]),
      category: "secret",
      severity: "critical",
      severitySource: "Plugin policy: exposed credentials are rated Critical",
      tool: "gitleaks",
      ruleId,
      title,
      message: "A value matching this secret rule was detected. The matched value is redacted by Gitleaks and is never included in this report or shown in the panel.",
      path: file,
      line,
      column,
      endLine: positiveInt(f.EndLine),
      remediation: "Rotate or revoke the exposed credential, remove it from the codebase, and purge it from version history if it was committed.",
      tags: Array.isArray(f.Tags) ? f.Tags.map(String).slice(0, 12) : [],
    };
    out.push(finding);
  }
  return out;
}

function severityFromScore(numeric) {
  if (!Number.isFinite(numeric) || numeric <= 0) return "unknown";
  if (numeric >= 9) return "critical";
  if (numeric >= 7) return "high";
  if (numeric >= 4) return "medium";
  return "low";
}

export function osvSeverity(vuln) {
  const db = vuln && vuln.database_specific;
  if (db && typeof db.severity === "string") {
    const mapped = normalizeSeverity(db.severity);
    if (mapped !== "unknown") return mapped;
  }
  const numeric = Number(vuln && vuln.max_severity);
  const fromScore = severityFromScore(numeric);
  if (fromScore !== "unknown") return fromScore;
  return "unknown";
}

export function osvGroupSeverity(group) {
  const raw = group && group.max_severity;
  if (raw === undefined || raw === null || raw === "") return "unknown";
  if (typeof raw === "string") {
    const mapped = normalizeSeverity(raw);
    if (mapped !== "unknown") return mapped;
  }
  return severityFromScore(Number(raw));
}

function osvFixedVersions(vuln, pkg) {
  const fixed = [];
  const affected = Array.isArray(vuln && vuln.affected) ? vuln.affected : [];
  for (const a of affected) {
    const ap = a && a.package;
    if (ap && pkg && (ap.name !== pkg.name || ap.ecosystem !== pkg.ecosystem)) continue;
    const ranges = Array.isArray(a && a.ranges) ? a.ranges : [];
    for (const range of ranges) {
      const events = Array.isArray(range && range.events) ? range.events : [];
      for (const ev of events) {
        if (ev && ev.fixed && !fixed.includes(String(ev.fixed))) fixed.push(String(ev.fixed));
      }
    }
    if (Array.isArray(a && a.versions) && a.versions.length && !fixed.length && packageHasSingleVersion(a.versions)) {
      // OSV version lists are affected versions, not fixes. Never treat them as fixes.
    }
  }
  return fixed;
}

function packageHasSingleVersion() {
  return false;
}

function osvAliases(vuln) {
  return Array.isArray(vuln && vuln.aliases) ? vuln.aliases.map(String) : [];
}

function osvReferences(vulns) {
  const seen = new Set();
  const out = [];
  for (const v of vulns) {
    const refs = Array.isArray(v && v.references) ? v.references : [];
    for (const r of refs) {
      const url = r && typeof r.url === "string" ? r.url : "";
      if (!/^https?:\/\//i.test(url) || seen.has(url)) continue;
      seen.add(url);
      out.push(url);
      if (out.length >= 5) return out;
    }
  }
  return out;
}

function osvCwes(vulns) {
  const set = new Set();
  for (const v of vulns) {
    const ids = v && v.database_specific && v.database_specific.cwe_ids;
    if (Array.isArray(ids)) for (const id of ids) if (id) set.add(String(id));
  }
  return Array.from(set).slice(0, 6);
}

export function normalizeOsv(raw, options = {}) {
  const workspace = options.workspace || process.cwd();
  if (raw === null || raw === undefined) throw new Error("Unrecognized OSV-Scanner report: expected a JSON object.");
  if (Array.isArray(raw)) throw new Error("Unrecognized OSV-Scanner report: expected the v2 JSON object with results.");
  if (typeof raw !== "object") throw new Error("Unrecognized OSV-Scanner report.");
  const results = Array.isArray(raw.results) ? raw.results : [];
  const out = [];
  const seen = new Set();
  for (const result of results) {
    if (!result || typeof result !== "object") continue;
    const manifest = relativePath((result.source && result.source.path) || "", workspace);
    const packages = Array.isArray(result.packages) ? result.packages : [];
    for (const entry of packages) {
      if (!entry || typeof entry !== "object") continue;
      const pkg = entry.package || {};
      const name = normalizeText(pkg.name);
      const version = normalizeText(pkg.version);
      const ecosystem = normalizeText(pkg.ecosystem);
      const vulns = Array.isArray(entry.vulnerabilities) ? entry.vulnerabilities.filter(v => v && typeof v === "object") : [];
      if (!vulns.length) continue;
      const byId = new Map();
      for (const v of vulns) {
        if (v.id) byId.set(String(v.id), v);
        for (const alias of osvAliases(v)) if (!byId.has(alias)) byId.set(alias, v);
      }
      const groups = Array.isArray(entry.groups) && entry.groups.length ? entry.groups : vulns.map(v => ({ ids: [v.id] }));
      for (const group of groups) {
        const ids = Array.isArray(group && group.ids) ? group.ids.map(String).filter(Boolean) : [];
        if (!ids.length) continue;
        const members = [];
        for (const id of ids) {
          const v = byId.get(id);
          if (v && !members.includes(v)) members.push(v);
        }
        if (!members.length) continue;
        const primaryId = ids[0];
        const rep = byId.get(primaryId) || members[0];
        const aliases = new Set();
        for (const id of ids) if (id !== primaryId) aliases.add(id);
        for (const v of members) {
          if (v.id && v.id !== primaryId) aliases.add(String(v.id));
          for (const a of osvAliases(v)) if (a !== primaryId) aliases.add(a);
        }
        let severity = "unknown";
        for (const v of members) {
          const s = osvSeverity(v);
          if (rankSeverity(s) < rankSeverity(severity)) severity = s;
        }
        if (severity === "unknown") {
          const groupSeverity = osvGroupSeverity(group);
          if (groupSeverity !== "unknown") severity = groupSeverity;
        }
        const fixedVersions = [];
        for (const v of members) {
          for (const fv of osvFixedVersions(v, { name, ecosystem })) if (!fixedVersions.includes(fv)) fixedVersions.push(fv);
        }
        const summary = normalizeText(rep.summary) || normalizeText(rep.details).slice(0, 180) || ("Known vulnerability " + primaryId + " in " + name + "@" + version);
        const details = truncateText(String(rep.details || "").trim(), MAX_DETAILS);
        const dedupeKey = [manifest, ecosystem, name, version, primaryId].join("|");
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);
        const finding = {
          id: stableId(["dependency", "osv-scanner", manifest, ecosystem, name, version, primaryId]),
          category: "dependency",
          severity,
          severitySource: severity === "unknown" ? "No severity in OSV advisory data" : "OSV advisory severity",
          tool: "osv-scanner",
          ruleId: primaryId,
          title: summary,
          message: summary,
          details,
          aliases: Array.from(aliases).slice(0, 8),
          references: osvReferences(members),
          cwe: osvCwes(members),
          path: manifest,
          line: null,
          column: null,
          package: {
            name,
            version,
            ecosystem,
            fixedVersion: fixedVersions[0] || null,
            fixedVersions: fixedVersions.slice(0, 5),
            manifest,
          },
          remediation: fixedVersions.length
            ? "Upgrade " + name + " to " + fixedVersions[0] + " or later, then refresh the lockfile."
            : "No fixed version is listed in the advisory data. Review the advisory and consider replacing or isolating the package.",
          tags: [],
        };
        out.push(finding);
      }
    }
  }
  return out;
}

function rankSeverity(severity) {
  const i = SEVERITIES.indexOf(severity);
  return i === -1 ? SEVERITIES.length : i;
}

const CATEGORY_RANK = { secret: 0, sast: 1, dependency: 2 };

export function compareFindings(a, b) {
  const sev = rankSeverity(a.severity) - rankSeverity(b.severity);
  if (sev) return sev;
  const cat = (CATEGORY_RANK[a.category] ?? 9) - (CATEGORY_RANK[b.category] ?? 9);
  if (cat) return cat;
  const pathCmp = String(a.path || "").localeCompare(String(b.path || ""));
  if (pathCmp) return pathCmp;
  const lineCmp = (Number(a.line) || 0) - (Number(b.line) || 0);
  if (lineCmp) return lineCmp;
  return String(a.ruleId || "").localeCompare(String(b.ruleId || ""));
}

export function summarizeFindings(findings, options = {}) {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  const byCategory = { sast: 0, secret: 0, dependency: 0 };
  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(bySeverity, f.severity)) bySeverity[f.severity] += 1;
    else bySeverity.unknown += 1;
    if (Object.prototype.hasOwnProperty.call(byCategory, f.category)) byCategory[f.category] += 1;
  }
  return {
    total: findings.length,
    bySeverity,
    byCategory,
    incomplete: !!options.incomplete,
    truncated: !!options.truncated,
    totalFound: options.totalFound == null ? findings.length : options.totalFound,
  };
}

export function computePosture(summary, scope) {
  const complete = !!summary && !summary.incomplete;
  if (!complete) {
    return { complete: false, score: null, grade: null, status: "incomplete", label: "Incomplete scan", scope: scope || "local" };
  }
  let penalty = 0;
  for (const sev of SEVERITIES) penalty += (summary.bySeverity[sev] || 0) * SEVERITY_WEIGHTS[sev];
  const score = Math.max(0, 100 - penalty);
  const grade = score >= 95 ? "A" : score >= 85 ? "B" : score >= 70 ? "C" : score >= 50 ? "D" : "F";
  const status = summary.total === 0 ? "clean" : (summary.bySeverity.critical || 0) + (summary.bySeverity.high || 0) > 0 ? "action" : "review";
  const label = status === "clean" ? "Clean for scanned scope" : status === "action" ? "Action needed" : "Review recommended";
  return { complete: true, score, grade, status, label, scope: scope || "local" };
}

// ---------- scan ----------

function requestedTools(scope) {
  return scope === "full" ? ["foxguard", "gitleaks", "osv-scanner"] : ["foxguard", "gitleaks"];
}

function toolErrorRun(t, status, startedAt) {
  return {
    id: t.id,
    name: t.name,
    role: t.role,
    status: status.status === "ready" ? "error" : status.status,
    version: status.installedVersion || status.version,
    source: status.source,
    durationMs: Date.now() - startedAt,
    findingCount: 0,
    error: status.status === "ready" ? "Scanner was not ready." : status.note || ("Scanner is " + status.status + "."),
  };
}

function parseReport(text) {
  return parseJsonLoose(text);
}

function runOneTool(t, ctx) {
  const startedAt = Date.now();
  const { status, workspace, runImpl, tmpDir } = ctx;
  if (!status || !status.available) return { run: toolErrorRun(t, status || { status: "missing", note: "Scanner is not installed." }, startedAt), findings: [] };
  const timeout = SCAN_TIMEOUTS_MS[t.id];
  let res;
  let findings = [];
  let error = null;
  try {
    if (t.id === "foxguard") {
      res = runImpl(status.path, ["--format", "json", "--severity", "low", "."], { cwd: workspace, timeout, env: minimalEnv(), windowsHide: true, maxBuffer: MAX_BUFFER });
      if (!res || res.error) error = "Foxguard " + failureText(res);
      else if (res.status !== 0 && res.status !== 1) error = "Foxguard scan failed (" + failureText(res) + ")";
      else {
        const raw = parseReport(res.stdout);
        if (!raw) error = "Foxguard returned no valid JSON report (" + failureText(res) + ").";
        else findings = normalizeFoxguard(raw, { workspace });
      }
    } else if (t.id === "gitleaks") {
      const reportPath = path.join(tmpDir, "gitleaks-report.json");
      res = runImpl(status.path, [
        "dir", ".", "--no-banner", "--no-color", "--redact=100", "--log-level", "warn",
        "--report-format", "json", "--report-path", reportPath, "--exit-code", "1",
      ], { cwd: workspace, timeout, env: minimalEnv(), windowsHide: true, maxBuffer: MAX_BUFFER });
      if (!res || res.error) error = "Gitleaks " + failureText(res);
      else if (res.status !== 0 && res.status !== 1) error = "Gitleaks scan failed (" + failureText(res) + ")";
      else if (!fs.existsSync(reportPath)) {
        if (res.status === 0) findings = [];
        else error = "Gitleaks exited with " + res.status + " but wrote no JSON report (" + failureText(res) + ").";
      } else {
        const raw = parseReport(fs.readFileSync(reportPath, "utf8"));
        if (!Array.isArray(raw)) error = "Gitleaks wrote an unrecognized JSON report.";
        else findings = normalizeGitleaks(raw, { workspace });
      }
    } else if (t.id === "osv-scanner") {
      res = runImpl(status.path, [
        "scan", "source", "-r", ".", "--format", "json", "--verbosity", "error",
      ], { cwd: workspace, timeout, env: minimalEnv(), windowsHide: true, maxBuffer: MAX_BUFFER });
      if (!res || res.error) error = "OSV-Scanner " + failureText(res);
      else if (res.status === 127) error = "OSV-Scanner could not reach api.osv.dev (exit 127). Check network access or use Local scope.";
      else if (res.status !== 0 && res.status !== 1) error = "OSV-Scanner scan failed (" + failureText(res) + ")";
      else {
        const raw = parseReport(res.stdout);
        if (!raw) error = "OSV-Scanner returned no valid JSON report (" + failureText(res) + ").";
        else findings = normalizeOsv(raw, { workspace });
      }
    } else {
      error = "Unsupported scanner: " + t.id;
    }
  } catch (e) {
    error = String((e && e.message) || e);
  }
  const durationMs = Date.now() - startedAt;
  return {
    run: {
      id: t.id,
      name: t.name,
      role: t.role,
      status: error ? "error" : "ok",
      version: status.installedVersion || status.version,
      source: status.source,
      durationMs,
      findingCount: error ? 0 : findings.length,
      error: error || null,
    },
    findings,
  };
}

export async function scanWorkspace(options = {}) {
  const dataDir = path.resolve(options.dataDir || defaultDataDir());
  const scope = options.scope === "full" ? "full" : "local";
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const runImpl = options.runImpl || runProcess;
  if (!options.workspace) return { ok: false, code: "invalid_workspace", error: "A workspace folder is required." };
  const workspace = path.resolve(options.workspace);
  try {
    if (!fs.statSync(workspace).isDirectory()) return { ok: false, code: "invalid_workspace", error: "Workspace is not a folder: " + workspace };
  } catch (_e) {
    return { ok: false, code: "invalid_workspace", error: "Workspace folder was not found: " + workspace };
  }

  const startedAt = new Date();
  const scanId = randomUUID();
  const tmpDir = path.join(securityRoot(dataDir), "tmp", "scan-" + scanId);
  fs.mkdirSync(tmpDir, { recursive: true });
  const statusResult = getStatuses({ dataDir, platform, arch, runImpl, lookupPath: options.lookupPath });
  const statusById = new Map(statusResult.tools.map(s => [s.id, s]));
  const requested = requestedTools(scope);
  const runs = [];
  const allFindings = [];
  try {
    for (const id of requested) {
      const t = TOOLS[id];
      const r = runOneTool(t, { status: statusById.get(id), workspace, runImpl, tmpDir });
      runs.push(r.run);
      for (const f of r.findings) allFindings.push(f);
    }
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_e) { /* best effort */ }
  }

  allFindings.sort(compareFindings);
  const incomplete = runs.some(r => r.status !== "ok");
  const totalFound = allFindings.length;
  const truncated = totalFound > MAX_FINDINGS;
  const kept = truncated ? allFindings.slice(0, MAX_FINDINGS) : allFindings;
  const summary = summarizeFindings(allFindings, { incomplete, truncated, totalFound });
  const posture = computePosture(summary, scope);
  const endedAt = new Date();
  return {
    ok: true,
    schemaVersion: SCHEMA_VERSION,
    scanId,
    workspace,
    scope,
    requestedTools: requested,
    startedAt: startedAt.toISOString(),
    endedAt: endedAt.toISOString(),
    durationMs: endedAt.getTime() - startedAt.getTime(),
    tools: runs,
    summary,
    posture,
    findings: kept,
  };
}

// ---------- CLI ----------

export function defaultDataDir() {
  return process.env.WORKSPACE_SECURITY_DATA_DIR || path.join(os.homedir(), ".opencode", "workspace-security");
}

export function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) continue;
    const key = token.slice(2);
    const next = argv[i + 1];
    if (next !== undefined && !next.startsWith("--")) {
      out[key] = next;
      i += 1;
    } else {
      out[key] = true;
    }
  }
  return out;
}

export async function main(argv = process.argv.slice(2)) {
  const command = argv[0];
  const opts = parseArgs(argv.slice(1));
  const dataDir = opts["data-dir"] ? path.resolve(String(opts["data-dir"])) : defaultDataDir();
  const platform = opts.platform ? String(opts.platform) : process.platform;
  const arch = opts.arch ? String(opts.arch) : process.arch;
  if (command === "status") {
    return getStatuses({ dataDir, platform, arch });
  }
  if (command === "install") {
    if (!opts.tool) return { ok: false, code: "invalid_args", error: "Use --tool <foxguard|gitleaks|osv-scanner>." };
    return installTool({ dataDir, toolId: String(opts.tool), platform, arch });
  }
  if (command === "scan") {
    if (!opts.workspace) return { ok: false, code: "invalid_args", error: "Use --workspace <folder> --scope <local|full>." };
    return scanWorkspace({ dataDir, workspace: String(opts.workspace), scope: opts.scope === "full" ? "full" : "local", platform, arch });
  }
  return { ok: false, code: "invalid_args", error: "Unknown command. Use status, install or scan." };
}

const invokedDirectly = (() => {
  try {
    return !!(process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href);
  } catch (_e) {
    return false;
  }
})();

if (invokedDirectly) {
  main()
    .then(result => {
      process.stdout.write(JSON.stringify(result) + "\n");
    })
    .catch(error => {
      process.stdout.write(JSON.stringify({ ok: false, code: "internal_error", error: String((error && error.message) || error) }) + "\n");
      process.exitCode = 1;
    });
}
