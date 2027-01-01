# Workspace Security

Report-only security posture for the current workspace. The plugin wraps three pinned, single-binary upstream scanners:

| Scanner | Finds | Runs | License |
| --- | --- | --- | --- |
| [Foxguard](https://github.com/0sec-labs/foxguard) `v0.14.2` | code issues (SAST) | offline, reads source files | Apache-2.0 |
| [Gitleaks](https://github.com/gitleaks/gitleaks) `v8.30.1` | exposed secrets | offline, working tree only | MIT |
| [OSV-Scanner](https://github.com/google/osv-scanner) `v2.8.1` | dependency advisories | sends package names and versions to `api.osv.dev` | Apache-2.0 |

Scanners are downloaded from GitHub only after an explicit confirmation, verified against a built-in SHA-256, and stored in the plugin data folder. Nothing is scanned or installed when the panel opens, and nothing inside the workspace is ever modified or created.

## Install

Requires OpenCode Desktop V2 with GUI plugin contract 1.22 or later, and Node.js 22 or later.

```sh
opencode plugin add github:ahmadkhanloo/opencode-workspace-security#v0.1.0
```

In **Settings > Extensions > Plugins**, review the requested process permission and enable the plugin. Open **Workspace Security** with `/security`.

As an alternative to the CLI, add this entry to the `plugins` array in `~/.config/opencode/opencode.json`:

```json
{
  "plugins": ["github:ahmadkhanloo/opencode-workspace-security#v0.1.0"]
}
```

Use only one installation method, restart OpenCode Desktop, then review and enable the plugin.

## Use

- Type `/security` in the composer, open **Workspace Security** from the session side panel's `+` menu, or click the session-header indicator once a scan exists for that workspace.
- The panel is split into tabs, so checks, fixes and scanner setup are separate:
  - **Overview** — posture score and grade, status badges, severity ribbon, per-category summary tiles (Code, Secrets, Dependencies, Suggestions), and the scope selector with **Scan workspace**. Installed-scanner status is not shown here; opening the panel only refreshes scanner status in the background.
  - **Code** — Foxguard (SAST) findings for the scanned scope.
  - **Secrets** — Gitleaks findings, always redacted.
  - **Deps** — OSV-Scanner dependency advisories, or an explicit "not checked in Local scope" / "did not finish" notice.
  - **Suggestions** — grouped, prioritized fixes derived from the findings of the last scan: rotate exposed credentials (grouped per rule), upgrade packages (per manifest, package and current → fixed version, with advisory IDs), and code rules with remediation and locations. 10 shown at a time with **Show more**; each suggestion links to its findings tab. Informational only — nothing is applied.
  - **Tools** — scanner cards (pin, license, size, URL, status), install confirmation, **Recheck**, **Troubleshooting & repair** (helper status, path, error and **Repair helper**), and **Privacy & scope**.
- **Tools** lists each scanner with its pin, license, size and download URL. **Install pinned** / **Install all** first shows a confirmation with the exact URL, asset, size, license, full SHA-256 and destination; nothing is downloaded until **Download & install** is pressed. Installs run one scanner at a time and stop at the first failure. **Recheck** refreshes status.
- Scopes (chosen on Overview):
  - **Local** — Foxguard and Gitleaks, fully offline.
  - **Full** — adds OSV-Scanner; package names, versions and ecosystems are sent to `api.osv.dev`, never source code.
- The primary button reads **Set up tools** when no scanner needed for the chosen scope is ready and opens **Tools**; otherwise **Scan workspace** runs only the scanners that are ready. Missing or failed scanners mark the scan **partial**; the score and grade are withheld rather than reported as clean.
- Category tabs show scanner state explicitly: a failed scanner shows a **Partial scan** notice (never an empty/clean tab), and **Deps** in Local scope says dependencies were not checked.
- Results show the posture score and grade, status, a severity ribbon with counts for Critical / High / Medium / Low / Unrated, which scanners ran (with version, source and duration), and finding cards with details (snippet or advisory text, source/sink context, CWE, confidence, tags, package, fixed version, aliases, references, fix guidance). Each findings tab has a severity filter that resets when switching tabs.
- Findings are sorted by severity (`critical` → `high` → `medium` → `low` → `unknown`), then category (`secret` → `sast` → `dependency`), then by path, line and rule. Each list shows 25 at a time with **Show more**.
- A failed scan keeps the last successful result and labels it **stale** with the error; Overview keeps the previous posture and tiles. Changing the routed workspace clears results, filters and expanded details but keeps the chosen scope preference.
- The `session.header` indicator appears only when an in-memory scan for the current workspace exists (`Clean`, `Partial · …`, or the worst severity count), and opens the panel.

## Helper troubleshooting

- The helper script is first written through the runtime's `App.WriteDataFileAsync`. If that is refused (for example `plugin data quota (64 MiB combined) exceeded` because the installed scanner binaries fill the plugin data folder), the plugin falls back to writing the gzip+base64 packed helper (`helper-packed.js`) directly with Node, using `Process.RunAsync` and the helper script as argv payload.
- **Tools → Troubleshooting & repair** shows the helper state (`Ready` when the runtime wrote it, `Node fallback` when Node wrote it, `Needs repair` on failure), the helper path, the collected failure reasons and a **Repair helper** button. The button clears the cached helper and rewrites it directly with Node (bypassing the refused runtime write), then rechecks scanner status. The same button appears on the helper error card when scanner status cannot be loaded.
- The repair action never downloads or installs anything. Node.js must be on `PATH` or in `C:\Program Files\nodejs`.
- After changing `init.js`, fully quit and reopen the OpenCode desktop app; a server-side plugin reload does not replace the desktop host's loaded copy.

## Agent (MCP) tools

When the runtime supports `ctx.AddMcpTool`, the plugin registers five tools for the OpenCode agent. They never install, download, edit or suppress anything; installing scanners still requires the user's explicit confirmation in **Tools**. Tool names are unique (`workspace_security_*`) and every result is JSON-safe with secrets redacted.

| Tool | Arguments | Returns |
| --- | --- | --- |
| `workspace_security_status` | none | Platform, each scanner's status/pin/version, `ready.local` / `ready.full`, and the missing scanner ids |
| `workspace_security_scan` | `scope` (`local` default, or `full`) | A fresh scan: `posture` (score/grade withheld when incomplete), `summary`, per-scanner `tools`, grouped `suggestions` and up to 8 `topFindings`; `notChecked: ["dependency"]` for Local scope |
| `workspace_security_findings` | `category` (`sast` / `secret` / `dependency`), `severity`, `limit` (default 20, max 100), `details` (boolean), `scope`, `refresh` (boolean) | Redacted findings from the cached scan for this workspace, or a fresh scan when no cached scan matches or `refresh` is true. `details: true` adds message, context, CWE, aliases, references and confidence; secret values are never included |
| `workspace_security_suggestions` | `limit` (default 40, max 100), `scope`, `refresh` (boolean) | Grouped fix suggestions (severity, action, count, locations, finding ids, package/fixed version, advisory ids) |
| `workspace_security_open` | `tab` (`overview`, `code`, `secrets`, `dependencies`, `suggestions`, `tools`) | Opens the panel on that tab without scanning |

- The workspace comes from the calling session (`targetSessionId` / `sessionId` via `Sessions.Get`, then `context.directory`, then the routed session).
- Scans are cached in memory per window. A matching cached scan is reused by `workspace_security_findings` and `workspace_security_suggestions`; a different `scope` or `refresh: true` runs a fresh scan (refresh keeps the cached scan's scope when `scope` is omitted).
- An agent scan of the workspace currently shown in the panel also updates the panel. `workspace_security_open` never scans; `workspace_security_status` and the other tools never install.

## Pinned scanners

Compatibility ranges accepted from `PATH`: Foxguard `0.14.x`, Gitleaks `8.x`, OSV-Scanner `2.x`. A verified managed install of the pinned version is preferred; a compatible system copy is used otherwise. System copies outside the range are rejected, never run. If no pinned asset exists for the platform and no compatible system copy is found, the scanner is reported as **unsupported**.

Pinned assets and SHA-256 checksums (from the upstream release assets, embedded in `scripts/workspace-security.mjs`):

| Scanner | Platform | Asset | SHA-256 | Size |
| --- | --- | --- | --- | --- |
| Foxguard `v0.14.2` | `win32-x64` | `foxguard-windows-x86_64.exe` | `83b1512b6e22463055cf45d16620578ac41f02a090f912069d9d4223ae517949` | 53.3 MB |
| Foxguard `v0.14.2` | `linux-x64` | `foxguard-linux-x86_64` | `6996b73f5bd60eaa173908e585808a4df63595e09be34b1d7a5a70457a0ebec8` | 57.8 MB |
| Foxguard `v0.14.2` | `linux-arm64` | `foxguard-linux-aarch64` | `db6df4e455740488efef3be01df2217f825e0878ff1e4288e945db2133cabb7c` | 55.2 MB |
| Foxguard `v0.14.2` | `darwin-x64` | `foxguard-macos-x86_64` | `9ca2576794fdf9bcdece6c034e4bc8f83d84eef6a66f53ed0ef1d108a9bf4104` | 55.6 MB |
| Foxguard `v0.14.2` | `darwin-arm64` | `foxguard-macos-aarch64` | `d81086ad96f46e07c863f33b64be1c5e14013d92f8e3344c6f17a23d8f34772f` | 54.3 MB |
| Gitleaks `v8.30.1` | `win32-x64` | `gitleaks_8.30.1_windows_x64.zip` | `d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e` | 8.0 MB |
| Gitleaks `v8.30.1` | `win32-arm64` | `gitleaks_8.30.1_windows_arm64.zip` | `b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f` | 7.3 MB |
| Gitleaks `v8.30.1` | `linux-x64` | `gitleaks_8.30.1_linux_x64.tar.gz` | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` | 7.8 MB |
| Gitleaks `v8.30.1` | `linux-arm64` | `gitleaks_8.30.1_linux_arm64.tar.gz` | `e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080` | 7.2 MB |
| Gitleaks `v8.30.1` | `darwin-x64` | `gitleaks_8.30.1_darwin_x64.tar.gz` | `dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709` | 8.0 MB |
| Gitleaks `v8.30.1` | `darwin-arm64` | `gitleaks_8.30.1_darwin_arm64.tar.gz` | `b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5` | 7.5 MB |
| OSV-Scanner `v2.8.1` | `win32-x64` | `osv-scanner_windows_amd64.exe` | `aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af` | 61.2 MB |
| OSV-Scanner `v2.8.1` | `win32-arm64` | `osv-scanner_windows_arm64.exe` | `b69ad6146847a06e01047dd1f67512745fd725289b67394235608943f6a087d9` | 56.4 MB |
| OSV-Scanner `v2.8.1` | `linux-x64` | `osv-scanner_linux_amd64` | `57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f` | 60.0 MB |
| OSV-Scanner `v2.8.1` | `linux-arm64` | `osv-scanner_linux_arm64` | `883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc` | 55.9 MB |
| OSV-Scanner `v2.8.1` | `darwin-x64` | `osv-scanner_darwin_amd64` | `a4c9f489224ef5e0696fb7bb4d85bacdf24b668107af0c072f91298d68662c45` | 61.3 MB |
| OSV-Scanner `v2.8.1` | `darwin-arm64` | `osv-scanner_darwin_arm64` | `93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5` | 57.6 MB |

There is no pinned Foxguard asset for `win32-arm64`; that platform needs a compatible system Foxguard on `PATH`.

### Install layout and verification

- Managed installs live under `<plugin data folder>/security-tools/bin/<tool>/<version>/<platform>-<arch>/` with an `installed.json` manifest (tool, version, asset, URL, SHA-256, platform, timestamp).
- Install flow: download (300 s timeout, 300 MB guard) → SHA-256 check → extract (`tar` with path-traversal validation, PowerShell `Expand-Archive` fallback for Windows zip) → version probe → atomic move into place. A checksum mismatch installs nothing and never executes the download.
- Status is reported as `ready`, `missing`, `incompatible`, `error` or `unsupported` with a note; a managed folder is trusted only when its manifest matches the pinned SHA-256 and the binary reports the pinned version.
- The plugin data folder is the runtime's plugin data directory; the exact path is shown in **Tools → Privacy & scope**.

### What a scan runs

The helper runs each requested scanner with the workspace as working directory and never writes into it. Gitleaks writes its JSON report to `<plugin data folder>/security-tools/tmp/scan-<id>/`, which is removed afterwards.

| Scanner | Command | Timeout |
| --- | --- | --- |
| Foxguard | `foxguard --format json --severity low .` | 180 s |
| Gitleaks | `gitleaks dir . --no-banner --no-color --redact=100 --log-level warn --report-format json --report-path <tmp>/gitleaks-report.json --exit-code 1` | 120 s |
| OSV-Scanner | `osv-scanner scan source -r . --format json --verbosity error` | 180 s |

Plugin-side process timeouts: status 45 s, install 420 s (per scanner), scan 600 s. A timeout, missing scanner, missing/invalid JSON report or non-zero scanner exit (other than Gitleaks/OSV "findings present" exit codes) marks that scanner `error` and the scan partial. An OSV network failure (including exit 127 from `api.osv.dev`) is reported as such while local scanner results are still returned.

## Scoring policy

- Severity weights: Critical `25`, High `12`, Medium `4`, Low `1`, Unrated (`unknown`) `4`.
- Score: `max(0, 100 − Σ weight × count)`. Grade: A `≥ 95`, B `≥ 85`, C `≥ 70`, D `≥ 50`, otherwise F.
- Status: `clean` (complete scan, zero findings), `action` (at least one Critical or High), `review` (only Medium, Low or Unrated findings).
- If any requested scanner did not complete, the scan is **incomplete**: score and grade are withheld (`—`), status is "Incomplete scan", and missing scanners are never treated as clean. Finding counts are still shown.
- Secret findings are rated **Critical** by plugin policy. Gitleaks runs with `--redact=100`, and the helper strips `Secret`, `Match` and `Line` from every report entry; only file, line/column, rule, description and rotation guidance reach the panel.
- Foxguard severity comes from its report; snippets are hidden for secret-like rules.
- OSV severity comes from advisory data (`database_specific.severity`, numeric `max_severity`, or `groups[].max_severity`, else the group's aggregate); advisories without a rating are labeled **Unrated** (`unknown`). Fixed versions come from `affected[].ranges[].events[].fixed`.
- Findings are capped at 500 listed items (`MAX_FINDINGS`). The summary counts and the score include every finding, and a truncation notice is shown.
- The score is a heuristic summary of scanner output for the scanned scope. It is not an audit opinion or a guarantee.

## Privacy and scope

- **Local** scope: Foxguard and Gitleaks run offline; neither the plugin nor the helper sends workspace data anywhere.
- **Full** scope: OSV-Scanner sends package names, versions and ecosystems to `api.osv.dev`; source code and file contents are not sent.
- Scanners honor their own configuration files in the workspace (for example `.foxguard.yml`, `.gitleaks.toml`, `.gitleaksignore`). Those files can change what a scanner reports.
- Report-only: nothing is edited, auto-fixed, committed, ignored or suppressed by the plugin. No baseline, no suppression management and no git-history scan.
- Scan results live in memory for the current window, are cleared on workspace change or reload, and are never written to disk. Only installed scanners, temp files during a scan (removed afterwards) and install manifests live in the plugin data folder.
- Downloads happen only from the pinned GitHub release URLs listed above, and only after the inline confirmation.

## Not in v1

Auto-fix or patch suggestions applied for you, baseline/suppression workflow, git history secret scan, SBOM export, scanning of OpenCode agent configuration, red-team/MCP prompt tooling, background or scheduled scans, and automatic installs during a scan.

## CLI helper

`scripts/workspace-security.mjs` exposes the same logic for terminals and tests and prints one JSON line per run:

```powershell
$ws = ".\scripts\workspace-security.mjs"
node $ws status  --data-dir "D:\path\to\data"
node $ws install --tool gitleaks --data-dir "D:\path\to\data"
node $ws scan    --workspace "D:\path\to\project" --scope local --data-dir "D:\path\to\data"
```

Without `--data-dir` the helper uses `%WORKSPACE_SECURITY_DATA_DIR%` or `~/.opencode/workspace-security`. The plugin always passes its own plugin data folder.

## Files

- `plugin.toml` — manifest (`contract = "1.22"`, capability `process`)
- `init.js` — panel (Overview, Code, Secrets, Deps, Suggestions, Tools), `/security` command, session-header indicator, state handling, UI, agent MCP tools
- `helper-source.js` — generated bundle of `scripts/workspace-security.mjs` (do not edit by hand; run `node sync-helpers.cjs`)
- `helper-packed.js` — generated gzip+base64 copy of the helper used for the direct Node write fallback
- `icons/security.svg` — panel/tab icon
- `scripts/workspace-security.mjs` — pinned tool lock, status, install, parsers, posture, scan
- `tests/workspace-security.cjs` — helper and panel tests
- `tests/fixtures/workspace-security/` — upstream report fixtures with provenance

## Tests

```powershell
node sync-helpers.cjs --check
node tests/workspace-security.cjs
```

The suite covers pin and checksum integrity, archive path validation, status detection (managed, `PATH` fallback, incompatible, unsupported), the three report normalizers, secret redaction, scoring and grading, scan completion/partial/clean cases, install guards, the panel flows (status-only open, explicit install confirmation, Overview/Code/Secrets/Deps/Suggestions/Tools tabs, suggestions grouping and pagination, scanner failure and Local-scope notices, stale and partial states, workspace reset, header indicator), and the MCP tools (registration, workspace resolution, status, scan, cached findings, suggestion grouping, partial and error results, open-without-scanning, no installs).

If the panel shows a load or permission error after an update, reload the plugin in **Settings → Extensions → Plugins**; it needs the `process` capability and Node.js on `PATH` (or in `C:\Program Files\nodejs`).
