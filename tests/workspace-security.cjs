const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const { pathToFileURL } = require('node:url');

const root = path.resolve(__dirname, '..');
const pluginDir = root;
const helperPath = path.join(root, 'scripts', 'workspace-security.mjs');
const fixtureDir = path.join(__dirname, 'fixtures', 'workspace-security');
const readFixture = name => fs.readFileSync(path.join(fixtureDir, name), 'utf8');
const tempDir = prefix => fs.mkdtempSync(path.join(os.tmpdir(), prefix));

let passed = 0;
function check(name, fn) {
  try { fn(); passed++; } catch (e) { console.error('FAIL:', name); throw e; }
}
async function checkAsync(name, fn) {
  try { await fn(); passed++; } catch (e) { console.error('FAIL:', name); throw e; }
}

(async () => {
  const h = await import(pathToFileURL(helperPath).href);

  // ---------- pinned tool lock ----------
  check('tool lock pins three scanners with full SHA-256 and URLs', () => {
    assert.deepEqual(h.TOOL_IDS, ['foxguard', 'gitleaks', 'osv-scanner']);
    for (const id of h.TOOL_IDS) {
      const t = h.TOOLS[id];
      assert.equal(t.id, id);
      assert.match(t.version, /^\d+\.\d+\.\d+$/);
      assert.match(t.license, /^(Apache-2\.0|MIT)$/);
      const assets = t.assets || t.archives;
      assert.ok(Object.keys(assets).length >= 5, id + ' should cover every platform');
      for (const [pk, a] of Object.entries(assets)) {
        assert.match(a.sha256, /^[0-9a-f]{64}$/, id + ' ' + pk + ' sha256');
        assert.ok(a.sizeMB > 0, id + ' ' + pk + ' size');
        const full = h.assetFor(id, ...pk.split('-'));
        assert.equal(full.file, a.file);
        assert.equal(full.url, 'https://github.com/' + t.repo + '/releases/download/v' + t.version + '/' + a.file);
      }
    }
    assert.equal(h.TOOLS.gitleaks.network, false);
    assert.equal(h.TOOLS['osv-scanner'].network, true);
    assert.equal(h.assetFor('foxguard', 'win32', 'x64').sha256, '83b1512b6e22463055cf45d16620578ac41f02a090f912069d9d4223ae517949');
    assert.equal(h.assetFor('gitleaks', 'win32', 'x64').sha256, 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e');
    assert.equal(h.assetFor('osv-scanner', 'win32', 'x64').sha256, 'aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af');
    assert.equal(h.assetFor('foxguard', 'aix', 'ppc64'), null);
  });

  check('checksum and archive safety helpers', () => {
    const buf = Buffer.from('hello');
    assert.equal(h.sha256Hex(buf), '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
    assert.equal(h.verifyChecksum(buf, '2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824'), true);
    assert.equal(h.verifyChecksum(buf, 'deadbeef'), false);
    assert.equal(h.verifyChecksum(buf, ''), false);
    assert.equal(h.validateArchiveEntries(['gitleaks.exe', './gitleaks.exe', 'bin/']), true);
    for (const bad of ['../evil.exe', 'a/../../evil.exe', '/etc/passwd', 'C:\\Windows\\evil.exe', '\\abs']) {
      assert.throws(() => h.validateArchiveEntries([bad]), /unsafe path/, bad);
    }
  });

  check('failure text sanitizes HTML and timeout errors', () => {
    assert.equal(h.failureText(null), 'no process result');
    assert.equal(h.failureText({ error: { code: 'ETIMEDOUT' } }), 'timed out');
    assert.equal(h.failureText({ status: 127, stderr: '<html><body>\n<p>Permission &amp; denied</p>\n</body></html>' }), 'exit 127: Permission denied');
    assert.equal(h.failureText({ status: 2, stderr: 'line one\nnetwork unreachable\n' }), 'exit 2: network unreachable');
  });

  check('version parsing and compatibility ranges', () => {
    assert.deepEqual(h.parseVersion('foxguard 0.14.2'), { major: 0, minor: 14, patch: 2, version: '0.14.2' });
    assert.equal(h.parseVersion('no version here'), null);
    assert.equal(h.isCompatible('foxguard', h.parseVersion('foxguard 0.14.2')), true);
    assert.equal(h.isCompatible('foxguard', h.parseVersion('foxguard 0.15.0')), false);
    assert.equal(h.isCompatible('foxguard', h.parseVersion('foxguard 1.14.0')), false);
    assert.equal(h.isCompatible('gitleaks', h.parseVersion('8.30.1')), true);
    assert.equal(h.isCompatible('gitleaks', h.parseVersion('9.0.0')), false);
    assert.equal(h.isCompatible('osv-scanner', h.parseVersion('osv-scanner version: 2.8.1\ncommit: abc')), true);
    assert.equal(h.isCompatible('osv-scanner', h.parseVersion('osv-scanner version: 1.9.0')), false);
    assert.equal(h.pickVersion('other 1.0.0 then 8.30.1', 'gitleaks').version, '8.30.1');
    assert.equal(h.pickVersion('tool v2.0.0 and v2.8.1', 'osv-scanner').version, '2.8.1');
    assert.equal(h.normalizeSeverity('MODERATE'), 'medium');
    assert.equal(h.normalizeSeverity('informational'), 'low');
    assert.equal(h.normalizeSeverity('bogus'), 'unknown');
  });

  // ---------- normalizers against upstream fixtures ----------
  check('foxguard v1 fixture normalizes with evidence, context and fix', () => {
    const out = h.normalizeFoxguard(JSON.parse(readFixture('foxguard-native-report-v1.json')), { workspace: root });
    assert.equal(out.length, 1);
    const f = out[0];
    assert.equal(f.category, 'sast');
    assert.equal(f.severity, 'critical');
    assert.equal(f.tool, 'foxguard');
    assert.equal(f.ruleId, 'js/taint-command-injection');
    assert.equal(f.path, 'fixtures/app.js');
    assert.equal(f.line, 12);
    assert.equal(f.column, 3);
    assert.equal(f.endLine, 12);
    assert.deepEqual(f.cwe, ['CWE-78']);
    assert.equal(f.confidence, 0.91);
    assert.equal(f.evidence, 'exec(request.query.cmd)');
    assert.deepEqual(f.context.map(c => c.label), ['Source', 'Sink']);
    assert.match(f.context[1].text, /child_process\.exec/);
    assert.match(f.remediation, /execFile/);
    assert.deepEqual(f.tags, ['security', 'injection']);
    assert.match(f.id, /^[0-9a-f]{16}$/);
    assert.deepEqual(h.normalizeFoxguard([{ rule_id: 'r', file: 'a.js', line: 1 }], { workspace: root }).map(x => x.severity), ['unknown']);
    assert.throws(() => h.normalizeFoxguard(null), /Unrecognized Foxguard/);
    assert.throws(() => h.normalizeFoxguard({ findings: 'x' }), /Unrecognized Foxguard/);
  });

  check('foxguard hides snippets for credential-like rules', () => {
    const raw = [{ rule_id: 'generic-api-key', description: 'Hardcoded API key', severity: 'high', file: 'src/config.js', line: 4, snippet: 'apiKey = "SUPERSECRET123"', cwe: 'CWE-798' }];
    const out = h.normalizeFoxguard(raw, { workspace: root });
    assert.equal(out.length, 1);
    assert.equal(out[0].evidence, undefined);
    assert.match(out[0].evidenceNote, /hidden/);
    assert.ok(!JSON.stringify(out).includes('SUPERSECRET123'));
  });

  check('gitleaks fixture is redacted and never exposes secret text', () => {
    const out = h.normalizeGitleaks(JSON.parse(readFixture('gitleaks-report.json')), { workspace: root });
    assert.equal(out.length, 1);
    const f = out[0];
    assert.equal(f.category, 'secret');
    assert.equal(f.tool, 'gitleaks');
    assert.equal(f.severity, 'critical');
    assert.equal(f.ruleId, 'test-rule');
    assert.equal(f.path, 'auth.py');
    assert.equal(f.line, 1);
    assert.equal(f.column, 1);
    assert.equal(f.endLine, 2);
    assert.match(f.title, /test-rule/);
    assert.match(f.message, /redacted/);
    assert.match(f.remediation, /Rotate or revoke/);
    assert.equal(f.evidence, undefined);
    const blob = JSON.stringify(out);
    assert.ok(!blob.includes('a secret'), 'secret value must not survive normalization');
    assert.ok(!blob.includes('line containing secret'), 'match text must not survive normalization');
    assert.ok(!/"(Secret|Match|Line|Fingerprint)"/.test(blob));
    assert.throws(() => h.normalizeGitleaks({}), /expected a JSON array/);
  });

  check('osv v2 fixture normalizes groups, severity, fixes and provenance', () => {
    const raw = JSON.parse(readFixture('osv-results.json'));
    const out = h.normalizeOsv(raw, { workspace: '/' });
    assert.equal(out.length, 2);
    const go = out.find(f => f.ruleId === 'GO-2021-0053');
    const rust = out.find(f => f.ruleId === 'GHSA-m5pq-gvj9-9vr8');
    assert.ok(go && rust);
    assert.equal(go.severity, 'unknown');
    assert.equal(go.severitySource, 'No severity in OSV advisory data');
    assert.equal(go.package.name, 'github.com/gogo/protobuf');
    assert.equal(go.package.version, '1.3.1');
    assert.equal(go.package.ecosystem, 'Go');
    assert.equal(go.package.fixedVersion, '1.3.2');
    assert.equal(go.path, 'path/to/go.mod');
    assert.equal(go.line, null);
    assert.equal(rust.severity, 'high');
    assert.equal(rust.severitySource, 'OSV advisory severity');
    assert.equal(rust.package.name, 'regex');
    assert.equal(rust.package.version, '1.5.1');
    assert.equal(rust.package.fixedVersion, '1.5.5');
    assert.equal(rust.path, 'path/to/sub-rust-project/Cargo.lock');
    assert.ok(rust.aliases.includes('RUSTSEC-2022-0013'));
    assert.ok(rust.aliases.includes('CVE-2022-24713'));
    assert.ok(rust.cwe.includes('CWE-400'));
    assert.ok(rust.references.length >= 1 && rust.references.every(u => /^https:\/\//.test(u)));
    assert.match(rust.remediation, /Upgrade regex to 1\.5\.5/);
    assert.equal(rust.details.length > 0, true);
    for (const f of out) {
      assert.equal(f.category, 'dependency');
      assert.equal(f.tool, 'osv-scanner');
      assert.match(f.id, /^[0-9a-f]{16}$/);
    }
    assert.throws(() => h.normalizeOsv([]), /expected the v2 JSON object/);
  });

  check('osv severity fallbacks: database_specific, numeric score, group max_severity', () => {
    assert.equal(h.osvSeverity({ database_specific: { severity: 'MODERATE' } }), 'medium');
    assert.equal(h.osvSeverity({ database_specific: { severity: 'LOW' } }), 'low');
    assert.equal(h.osvSeverity({ max_severity: 9.1 }), 'critical');
    assert.equal(h.osvSeverity({ max_severity: 7.5 }), 'high');
    assert.equal(h.osvSeverity({ max_severity: 5 }), 'medium');
    assert.equal(h.osvSeverity({ max_severity: 2.1 }), 'low');
    assert.equal(h.osvSeverity({ max_severity: 0 }), 'unknown');
    assert.equal(h.osvSeverity({}), 'unknown');
    assert.equal(h.osvGroupSeverity({ max_severity: 8.1 }), 'high');
    assert.equal(h.osvGroupSeverity({ max_severity: 'CRITICAL' }), 'critical');
    assert.equal(h.osvGroupSeverity({}), 'unknown');
    const raw = {
      results: [{
        source: { path: '/ws/package-lock.json' },
        packages: [{
          package: { name: 'left-pad', version: '1.0.0', ecosystem: 'npm' },
          groups: [{ ids: ['OSV-2026-1'], max_severity: '8.8' }],
          vulnerabilities: [{ id: 'OSV-2026-1', summary: 'Prototype pollution', affected: [{ package: { name: 'left-pad', ecosystem: 'npm' }, ranges: [{ events: [{ introduced: '0' }, { fixed: '1.0.1' }] }] }] }],
        }],
      }],
    };
    const out = h.normalizeOsv(raw, { workspace: '/ws' });
    assert.equal(out.length, 1);
    assert.equal(out[0].severity, 'high');
    assert.equal(out[0].severitySource, 'OSV advisory severity');
    assert.equal(out[0].package.fixedVersion, '1.0.1');
    assert.equal(out[0].path, 'package-lock.json');
  });

  // ---------- summary and posture ----------
  const fixtureFindings = () => [
    ...h.normalizeFoxguard(JSON.parse(readFixture('foxguard-native-report-v1.json')), { workspace: root }),
    ...h.normalizeGitleaks(JSON.parse(readFixture('gitleaks-report.json')), { workspace: root }),
    ...h.normalizeOsv(JSON.parse(readFixture('osv-results.json')), { workspace: '/' }),
  ];

  check('summary and posture scoring policy', () => {
    assert.deepEqual(h.SEVERITY_WEIGHTS, { critical: 25, high: 12, medium: 4, low: 1, unknown: 4 });
    const all = fixtureFindings().sort(h.compareFindings);
    assert.deepEqual(all.map(f => f.severity), ['critical', 'critical', 'high', 'unknown']);
    assert.equal(all[0].category, 'secret', 'secret sorts before sast at the same severity');
    const summary = h.summarizeFindings(all);
    assert.deepEqual(summary, {
      total: 4,
      bySeverity: { critical: 2, high: 1, medium: 0, low: 0, unknown: 1 },
      byCategory: { sast: 1, secret: 1, dependency: 2 },
      incomplete: false,
      truncated: false,
      totalFound: 4,
    });
    assert.deepEqual(h.computePosture(summary, 'local'), { complete: true, score: 34, grade: 'F', status: 'action', label: 'Action needed', scope: 'local' });
    assert.deepEqual(h.computePosture(h.summarizeFindings([]), 'full'), { complete: true, score: 100, grade: 'A', status: 'clean', label: 'Clean for scanned scope', scope: 'full' });
    const partial = h.computePosture(h.summarizeFindings(all, { incomplete: true }), 'local');
    assert.deepEqual(partial, { complete: false, score: null, grade: null, status: 'incomplete', label: 'Incomplete scan', scope: 'local' });
    const fake = (severity, n) => h.summarizeFindings(Array.from({ length: n }, () => ({ severity, category: 'sast' })));
    assert.equal(h.computePosture(fake('low', 4)).score, 96);
    assert.equal(h.computePosture(fake('low', 4)).grade, 'A');
    assert.equal(h.computePosture(fake('medium', 2)).score, 92);
    assert.equal(h.computePosture(fake('medium', 2)).grade, 'B');
    assert.equal(h.computePosture(fake('high', 1)).score, 88);
    assert.equal(h.computePosture(fake('high', 1)).grade, 'B');
    assert.equal(h.computePosture(fake('high', 3)).score, 64);
    assert.equal(h.computePosture(fake('high', 3)).grade, 'D');
    assert.equal(h.computePosture(fake('critical', 3)).score, 25);
    assert.equal(h.computePosture(fake('critical', 3)).grade, 'F');
    assert.equal(h.computePosture(fake('unknown', 1)).score, 96);
    assert.equal(h.computePosture(fake('medium', 2)).status, 'review');
    assert.equal(h.computePosture(fake('high', 1)).status, 'action');
    assert.equal(h.computePosture(fake('low', 1)).status, 'review');
  });

  // ---------- status detection ----------
  function writeManaged(dataDir, id, platform = 'win32', arch = 'x64') {
    const t = h.TOOLS[id];
    const pk = h.platformKey(platform, arch);
    const asset = h.assetFor(id, platform, arch);
    const dir = h.managedToolDir(dataDir, id, t.version, platform, arch);
    fs.mkdirSync(dir, { recursive: true });
    const exe = h.managedBinaryPath(dataDir, id, t.version, platform, arch);
    fs.writeFileSync(exe, 'fake-binary');
    fs.writeFileSync(path.join(dir, 'installed.json'), JSON.stringify({ schemaVersion: 1, tool: id, version: t.version, asset: asset.file, url: asset.url, sha256: asset.sha256, platform: pk }));
    return exe;
  }
  const probeOutput = { foxguard: 'foxguard 0.14.2\n', gitleaks: '8.30.1\n', 'osv-scanner': 'osv-scanner version: 2.8.1\ncommit: abc\n' };
  function probeRun(overrides = {}) {
    const calls = [];
    const run = (program, args) => {
      calls.push({ program, args });
      const base = path.basename(String(program)).toLowerCase().replace(/\.exe$/, '');
      for (const id of h.TOOL_IDS) {
        if (base === id || String(program).toLowerCase().includes(id)) {
          const value = Object.prototype.hasOwnProperty.call(overrides, id) ? overrides[id] : { status: 0, stdout: probeOutput[id], stderr: '' };
          return typeof value === 'function' ? value(program, args) : value;
        }
      }
      return { status: 1, stdout: '', stderr: 'unknown program' };
    };
    run.calls = calls;
    return run;
  }

  check('getStatuses: managed, PATH fallback, incompatible and unsupported', () => {
    const dataDir = tempDir('ws-sec-status-');
    try {
      writeManaged(dataDir, 'foxguard');
      const managedExe = writeManaged(dataDir, 'gitleaks');
      // gitleaks managed binary reports the wrong version -> falls back to PATH
      const run = probeRun({ gitleaks: (program) => ({ status: 0, stdout: String(program) === managedExe ? '7.0.0\n' : '8.30.1\n', stderr: '' }) });
      const lookup = (id) => id === 'gitleaks' ? '/usr/bin/gitleaks' : id === 'osv-scanner' ? '/usr/bin/osv-scanner' : null;
      const res = h.getStatuses({ dataDir, platform: 'win32', arch: 'x64', runImpl: run, lookupPath: lookup });
      assert.equal(res.ok, true);
      assert.equal(res.platform, 'win32-x64');
      const byId = Object.fromEntries(res.tools.map(t => [t.id, t]));
      assert.equal(byId.foxguard.status, 'ready');
      assert.equal(byId.foxguard.source, 'managed');
      assert.equal(byId.foxguard.pinned, true);
      assert.equal(byId.foxguard.path, h.managedBinaryPath(dataDir, 'foxguard', '0.14.2', 'win32', 'x64'));
      assert.equal(byId.foxguard.path.endsWith(path.join('bin', 'foxguard', '0.14.2', 'win32-x64', 'foxguard.exe')), true);
      assert.notEqual(h.managedToolDir(dataDir, 'foxguard', '0.14.2', 'win32', 'arm64'), h.managedToolDir(dataDir, 'foxguard', '0.14.2', 'win32', 'x64'), 'managed folders are separated by architecture');
      assert.equal(h.managedBinaryPath(dataDir, 'foxguard', '0.14.2', 'darwin', 'arm64').endsWith(path.join('darwin-arm64', 'foxguard')), true);
      assert.match(byId.foxguard.note, /verified SHA-256/);
      assert.equal(byId.gitleaks.status, 'ready');
      assert.equal(byId.gitleaks.source, 'path');
      assert.equal(byId.gitleaks.pinned, true);
      assert.equal(byId['osv-scanner'].status, 'ready');
      assert.equal(byId['osv-scanner'].source, 'path');
      assert.equal(byId['osv-scanner'].network, true);
      assert.equal(byId['osv-scanner'].downloadUrl, 'https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_windows_amd64.exe');
      for (const t of res.tools) {
        assert.equal(t.platformSupported, true);
        assert.match(t.sha256, /^[0-9a-f]{64}$/);
        assert.equal(t.pinnedVersion, t.version);
      }
    } finally { fs.rmSync(dataDir, { recursive: true, force: true }); }
  });

  check('getStatuses: incompatible PATH version is rejected, missing stays missing', () => {
    const dataDir = tempDir('ws-sec-status-');
    try {
      const run = probeRun({ foxguard: { status: 0, stdout: 'foxguard 0.15.0\n', stderr: '' } });
      const lookup = (id) => id === 'foxguard' ? '/usr/bin/foxguard' : null;
      const byId = Object.fromEntries(h.getStatuses({ dataDir, platform: 'win32', arch: 'x64', runImpl: run, lookupPath: lookup }).tools.map(t => [t.id, t]));
      assert.equal(byId.foxguard.status, 'incompatible');
      assert.equal(byId.foxguard.available, false);
      assert.match(byId.foxguard.note, /expects 0\.14\.x/);
      assert.equal(byId.gitleaks.status, 'missing');
      assert.equal(byId['osv-scanner'].status, 'missing');
      assert.equal(h.getStatuses({ dataDir, platform: 'aix', arch: 'ppc64', runImpl: run, lookupPath: () => null }).tools.every(t => t.status === 'unsupported'), true);
    } finally { fs.rmSync(dataDir, { recursive: true, force: true }); }
  });

  // ---------- archive extraction and install guards ----------
  check('extractWithTar extracts the expected entry and rejects unsafe or wrong archives', () => {
    const tmp = tempDir('ws-sec-tar-');
    try {
      const archive = path.join(tmp, 'gitleaks.zip');
      fs.writeFileSync(archive, 'zip');
      const asset = { kind: 'zip', file: 'gitleaks.zip', entry: 'gitleaks.exe' };
      const makeRun = listing => (program, args) => {
        if (args[0] === '-tf') return { status: 0, stdout: listing, stderr: '' };
        const dir = args[args.indexOf('-C') + 1];
        fs.writeFileSync(path.join(dir, 'gitleaks.exe'), 'bin');
        return { status: 0, stdout: '', stderr: '' };
      };
      const stage1 = path.join(tmp, 's1');
      fs.mkdirSync(stage1);
      const out = h.extractWithTar({ archivePath: archive, asset, stagingDir: stage1, runImpl: makeRun('./gitleaks.exe\nREADME.md\n') });
      assert.equal(out, path.join(stage1, 'gitleaks.exe'));
      assert.equal(fs.existsSync(out), true);
      const stage2 = path.join(tmp, 's2');
      fs.mkdirSync(stage2);
      assert.throws(() => h.extractWithTar({ archivePath: archive, asset, stagingDir: stage2, runImpl: makeRun('../gitleaks.exe\n') }), /unsafe path/);
      assert.throws(() => h.extractWithTar({ archivePath: archive, asset, stagingDir: stage2, runImpl: makeRun('other.txt\n') }), /does not contain the expected entry/);
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  });

  await checkAsync('installTool guards: unknown tool, unsupported platform, download failure, checksum mismatch', async () => {
    const dataDir = tempDir('ws-sec-install-');
    try {
      assert.equal((await h.installTool({ dataDir, toolId: 'nope' })).code, 'unknown_tool');
      assert.equal((await h.installTool({ dataDir, toolId: 'foxguard', platform: 'aix', arch: 'ppc64' })).code, 'unsupported');
      const failFetch = await h.installTool({ dataDir, toolId: 'foxguard', platform: 'win32', arch: 'x64', fetchImpl: async () => ({ ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) }) });
      assert.equal(failFetch.ok, false);
      assert.equal(failFetch.code, 'download_failed');
      assert.match(failFetch.error, /404/);
      const thrownFetch = await h.installTool({ dataDir, toolId: 'foxguard', platform: 'win32', arch: 'x64', fetchImpl: async () => { throw new Error('offline'); } });
      assert.equal(thrownFetch.code, 'download_failed');
      let probed = false;
      const badFetch = await h.installTool({
        dataDir, toolId: 'foxguard', platform: 'win32', arch: 'x64',
        fetchImpl: async () => ({ ok: true, status: 200, arrayBuffer: async () => Uint8Array.from([1, 2, 3, 4]).buffer }),
        runImpl: () => { probed = true; return { status: 0, stdout: '', stderr: '' }; },
      });
      assert.equal(badFetch.ok, false);
      assert.equal(badFetch.code, 'checksum_mismatch');
      assert.match(badFetch.error, /Checksum mismatch for foxguard-windows-x86_64\.exe/);
      assert.match(badFetch.error, /Nothing was installed/);
      assert.equal(probed, false, 'a mismatched download must never be executed');
      assert.equal(fs.existsSync(path.join(dataDir, 'security-tools', 'bin')), false, 'nothing may be installed on mismatch');
      assert.deepEqual(fs.readdirSync(path.join(dataDir, 'security-tools', 'tmp')), [], 'staging folders are cleaned up');
    } finally { fs.rmSync(dataDir, { recursive: true, force: true }); }
  });

  // ---------- scanWorkspace ----------
  function scanRun(workspaceModifier) {
    const run = (program, args) => {
      const base = path.basename(String(program)).toLowerCase().replace(/\.exe$/, '');
      if (args.includes('--format') && args.includes('json') && args.includes('--severity')) {
        return { status: 1, stdout: readFixture('foxguard-native-report-v1.json'), stderr: '' };
      }
      if (args[0] === 'dir' && args.includes('--report-path')) {
        const report = args[args.indexOf('--report-path') + 1];
        fs.writeFileSync(report, readFixture('gitleaks-report.json'));
        return { status: 1, stdout: '', stderr: '' };
      }
      if (args[0] === 'scan' && args[1] === 'source') {
        return workspaceModifier ? workspaceModifier(program, args) : { status: 0, stdout: readFixture('osv-results.json'), stderr: '' };
      }
      if (base === 'foxguard') return { status: 0, stdout: probeOutput.foxguard, stderr: '' };
      if (base === 'gitleaks') return { status: 0, stdout: probeOutput.gitleaks, stderr: '' };
      if (base === 'osv-scanner') return { status: 0, stdout: probeOutput['osv-scanner'], stderr: '' };
      return { status: 1, stdout: '', stderr: 'unexpected' };
    };
    return run;
  }

  await checkAsync('scanWorkspace local and full scopes with mocked scanners', async () => {
    const dataDir = tempDir('ws-sec-scan-');
    const workspace = tempDir('ws-sec-ws-');
    try {
      writeManaged(dataDir, 'foxguard');
      writeManaged(dataDir, 'gitleaks');
      const run = scanRun();
      const local = await h.scanWorkspace({ dataDir, workspace, scope: 'local', platform: 'win32', arch: 'x64', runImpl: run, lookupPath: () => null });
      assert.equal(local.ok, true);
      assert.equal(local.scope, 'local');
      assert.deepEqual(local.requestedTools, ['foxguard', 'gitleaks']);
      assert.equal(local.tools.length, 2);
      assert.ok(local.tools.every(r => r.status === 'ok' && r.source === 'managed'));
      assert.equal(local.findings.length, 2);
      assert.deepEqual(local.summary.bySeverity, { critical: 2, high: 0, medium: 0, low: 0, unknown: 0 });
      assert.equal(local.summary.incomplete, false);
      assert.equal(local.posture.score, 50);
      assert.equal(local.posture.grade, 'D');
      assert.equal(local.posture.status, 'action');
      assert.match(local.scanId, /^[0-9a-f-]{36}$/);
      assert.ok(Date.parse(local.endedAt) >= Date.parse(local.startedAt));

      writeManaged(dataDir, 'osv-scanner');
      const full = await h.scanWorkspace({ dataDir, workspace, scope: 'full', platform: 'win32', arch: 'x64', runImpl: run, lookupPath: () => null });
      assert.equal(full.ok, true);
      assert.equal(full.findings.length, 4);
      assert.deepEqual(full.summary.byCategory, { sast: 1, secret: 1, dependency: 2 });
      assert.equal(full.posture.score, 34);
      assert.equal(full.posture.grade, 'F');
      assert.ok(!JSON.stringify(full).includes('a secret'));
      const pathText = full.tools.map(r => r.name + ':' + r.status + ':' + r.version).join(',');
      assert.equal(pathText, 'Foxguard:ok:0.14.2,Gitleaks:ok:8.30.1,OSV-Scanner:ok:2.8.1');
      assert.deepEqual(fs.readdirSync(workspace), [], 'the scan must never write into the workspace');
      assert.deepEqual(fs.readdirSync(path.join(dataDir, 'security-tools', 'tmp')), [], 'temporary scan reports are removed');
    } finally {
      fs.rmSync(dataDir, { recursive: true, force: true });
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  await checkAsync('scanWorkspace marks missing and failing scanners incomplete and withholds the score', async () => {
    const dataDir = tempDir('ws-sec-scan-');
    const workspace = tempDir('ws-sec-ws-');
    try {
      writeManaged(dataDir, 'foxguard');
      const missing = await h.scanWorkspace({ dataDir, workspace, scope: 'local', platform: 'win32', arch: 'x64', runImpl: scanRun(), lookupPath: () => null });
      assert.equal(missing.ok, true);
      assert.equal(missing.summary.incomplete, true);
      assert.equal(missing.posture.complete, false);
      assert.equal(missing.posture.score, null);
      assert.equal(missing.posture.grade, null);
      assert.equal(missing.posture.label, 'Incomplete scan');
      const g = missing.tools.find(r => r.id === 'gitleaks');
      assert.equal(g.status, 'missing');
      assert.equal(g.findingCount, 0);
      assert.match(g.error, /not installed/i);
      assert.equal(missing.findings.length, 1, 'findings from the scanner that ran are still returned');

      writeManaged(dataDir, 'gitleaks');
      writeManaged(dataDir, 'osv-scanner');
      const failing = await h.scanWorkspace({
        dataDir, workspace, scope: 'full', platform: 'win32', arch: 'x64', lookupPath: () => null,
        runImpl: scanRun(() => ({ status: 2, stdout: '', stderr: 'network unreachable' })),
      });
      assert.equal(failing.ok, true);
      assert.equal(failing.summary.incomplete, true);
      assert.equal(failing.posture.score, null);
      const osvRun = failing.tools.find(r => r.id === 'osv-scanner');
      assert.equal(osvRun.status, 'error');
      assert.match(osvRun.error, /exit 2: network unreachable/);
      assert.equal(failing.findings.length, 2);

      const blocked = await h.scanWorkspace({
        dataDir, workspace, scope: 'full', platform: 'win32', arch: 'x64', lookupPath: () => null,
        runImpl: scanRun(() => ({ status: 127, stdout: '', stderr: '<html><body>\n<p>403 Forbidden</p>\n</body></html>' })),
      });
      const blockedRun = blocked.tools.find(r => r.id === 'osv-scanner');
      assert.equal(blockedRun.status, 'error');
      assert.equal(blockedRun.error, 'OSV-Scanner could not reach api.osv.dev (exit 127). Check network access or use Local scope.');
      assert.equal(blocked.summary.incomplete, true);
      assert.equal(blocked.posture.score, null);
      assert.equal(blocked.findings.length, 2, 'local scanner results still come back when the advisory lookup fails');
    } finally {
      fs.rmSync(dataDir, { recursive: true, force: true });
      fs.rmSync(workspace, { recursive: true, force: true });
    }
  });

  await checkAsync('scanWorkspace rejects missing workspaces and CLI main returns JSON-ready objects', async () => {
    const dataDir = tempDir('ws-sec-cli-');
    try {
      const bad = await h.scanWorkspace({ dataDir, workspace: path.join(dataDir, 'does-not-exist') });
      assert.equal(bad.ok, false);
      assert.equal(bad.code, 'invalid_workspace');
      assert.equal((await h.main(['bogus'])).code, 'invalid_args');
      assert.equal((await h.main(['scan', '--data-dir', dataDir])).code, 'invalid_args');
      const status = await h.main(['status', '--data-dir', dataDir, '--platform', 'aix', '--arch', 'ppc64']);
      assert.equal(status.ok, true);
      assert.equal(status.tools.length, 3);
      assert.equal(status.platform, 'aix-ppc64');
    } finally { fs.rmSync(dataDir, { recursive: true, force: true }); }
  });

  console.log('PASS workspace-security helper: ' + passed + ' checks (pins, checksums, archive safety, status, normalizers, redaction, posture, scan, install guards)');

  // ---------- window panel harness ----------
  const ui = new Proxy({}, {
    get: (_t, name) => (...a) => ({
      type: String(name),
      props: a[0] && typeof a[0] === 'object' && !Array.isArray(a[0]) ? a[0] : (a[1] && typeof a[1] === 'object' ? a[1] : {}),
      children: Array.isArray(a[1]) ? a[1] : [],
      text: typeof a[0] === 'string' ? a[0] : undefined,
    }),
  });
  const flatten = x => (!x ? [] : [x, ...(x.children || []).flatMap(flatten)]);
  function boot(options) {
    const ctl = { dir: 'test-root', composerDir: '', version: 0, calls: [], writes: [], opened: [], pending: [], commands: [], slots: [], mcpTools: [], sessions: {}, panel: null };
    const view = { Memo: (_k, _v, f) => f() };
    const task = {
      spawn: f => { ctl.pending.push(Promise.resolve().then(f)); },
      defer: f => { ctl.pending.push(Promise.resolve().then(f)); },
    };
    const services = {
      Layout: { OpenPanel: id => ctl.opened.push(id) },
      I18n: { Date: () => '2027-01-01 10:00' },
      Sessions: { Routed: () => ({ directory: ctl.dir }), Get: sid => ctl.sessions[sid] || null },
      Composer: { Directory: () => ctl.composerDir || '' },
      App: {
        TempDir: () => '/tmp/ws',
        PluginDataDir: () => '/data/ws-security',
        WriteDataFileAsync: async (name, src, opts) => { ctl.writes.push({ name, src, opts }); return options.write ? options.write(name, src, opts, ctl) : { ok: true }; },
      },
      Process: {
        RunAsync: async req => {
          ctl.calls.push({ program: req.program, args: req.args, cmd: req.args[1], timeout: req.timeout });
          return options.run(req, ctl);
        },
      },
    };
    const ctx = {
      GetService: n => services[n],
      CreateSignal: () => ({ Fire() { ctl.version++; }, Version: () => ctl.version }),
      AddCommand: c => ctl.commands.push(c),
      AddPanel: p => { ctl.panel = p; },
      AddSlot: s => ctl.slots.push(s),
      AddMcpTool: t => { ctl.mcpTools.push(t); return { Withdraw() {} }; },
    };
    const mod = { exports: {} };
    vm.runInNewContext(fs.readFileSync(path.join(pluginDir, 'init.js'), 'utf8'), {
      module: mod,
      task,
      require: n => n === '@opencode/plugin' ? { defineWindow: f => f }
        : n === '@opencode/ui' ? ui
          : n === './helper-source.js' ? require(path.join(pluginDir, 'helper-source.js'))
            : n === './helper-packed.js' ? require(path.join(pluginDir, 'helper-packed.js'))
              : null,
    });
    mod.exports(ctx);
    return {
      ctl,
      view,
      panel: ctl.panel,
      slots: ctl.slots,
      commands: ctl.commands,
      mcpTools: ctl.mcpTools,
      nodes: () => flatten(ctl.panel.render(view)),
      settle: async (n = 120) => { for (let i = 0; i < n; i++) await Promise.resolve(); },
    };
  }
  const byKey = (nodes, key) => nodes.find(x => x.props && (x.props.key === key || (x.props.key && String(x.props.key).startsWith(key))));
  const btn = (nodes, text, label) => {
    const b = nodes.find(x => x.type === 'button' && (text === null || x.props.text === text) && (!label || x.props.label === label));
    assert.ok(b, 'Missing button ' + text + (label ? ' / ' + label : ''));
    return b;
  };
  const btnK = (nodes, key) => {
    const b = nodes.find(x => x.type === 'button' && x.props.key === key);
    assert.ok(b, 'Missing keyed button ' + key);
    return b;
  };
  const textOf = nodes => nodes.map(x => x.text || (typeof x.props.text === 'string' ? x.props.text : '') || '').join('\n');
  const badgeTexts = nodes => nodes.filter(x => x.type === 'badge').map(x => x.props.text);
  const kvValue = (nodes, label) => {
    const row = nodes.find(x => x.type === 'row' && x.children && x.children[0] && x.children[0].text === label);
    return row && row.children[1] ? row.children[1].text : undefined;
  };
  const findingKeys = nodes => nodes.filter(x => typeof x.props.key === 'string' && x.props.key.startsWith('finding-')).map(x => x.props.key.slice('finding-'.length));

  const PINS = {
    foxguard: { name: 'Foxguard', role: 'SAST', category: 'sast', license: 'Apache-2.0', version: '0.14.2', sizeMB: 53.3, network: false, file: 'foxguard-windows-x86_64.exe', repo: '0sec-labs/foxguard', sha: '83b1512b6e22463055cf45d16620578ac41f02a090f912069d9d4223ae517949' },
    gitleaks: { name: 'Gitleaks', role: 'Secrets', category: 'secret', license: 'MIT', version: '8.30.1', sizeMB: 8, network: false, file: 'gitleaks_8.30.1_windows_x64.zip', repo: 'gitleaks/gitleaks', sha: 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e' },
    'osv-scanner': { name: 'OSV-Scanner', role: 'Dependencies', category: 'dependency', license: 'Apache-2.0', version: '2.8.1', sizeMB: 61.2, network: true, file: 'osv-scanner_windows_amd64.exe', repo: 'google/osv-scanner', sha: 'aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af' },
  };
  function toolList(ready) {
    return Object.entries(PINS).map(([id, p]) => {
      const base = {
        id, name: p.name, role: p.role, category: p.category, license: p.license, compatibility: 'x', network: p.network, sizeMB: p.sizeMB,
        pinnedVersion: p.version, version: p.version, platformSupported: true,
        downloadUrl: 'https://github.com/' + p.repo + '/releases/download/v' + p.version + '/' + p.file,
        sha256: p.sha, assetFile: p.file, platform: 'win32-x64', timeoutMs: 1000,
        managedDir: '/data/security-tools/bin/' + id + '/' + p.version + '/win32-x64',
      };
      return ready.includes(id)
        ? { ...base, status: 'ready', available: true, source: 'managed', path: base.managedDir + '/' + id + '.exe', installedVersion: p.version, pinned: true, note: 'Managed install · pinned v' + p.version + ' · verified SHA-256 at install' }
        : { ...base, status: 'missing', available: false, source: 'none', path: null, installedVersion: null, note: 'Not installed. Install pinned v' + p.version + ' (' + p.sizeMB + ' MB) or put a compatible build on PATH.' };
    });
  }
  const pinUrl = id => { const p = PINS[id]; return 'https://github.com/' + p.repo + '/releases/download/v' + p.version + '/' + p.file; };
  const SAST_TITLE = 'Untrusted input reaches a command execution sink';
  function mkFinding(i, category, severity, extra = {}) {
    const f = {
      id: 'f' + i, category, severity,
      tool: category === 'sast' ? 'foxguard' : category === 'secret' ? 'gitleaks' : 'osv-scanner',
      ruleId: (category === 'sast' ? 'js/taint-command-injection' : category === 'secret' ? 'generic-api-key' : 'GHSA-m5pq-gvj9-9vr8') + '-' + i,
      title: category === 'sast' ? SAST_TITLE + ' #' + i : category === 'secret' ? 'Potential secret detected by rule generic-api-key-' + i : 'Prototype pollution in ' + (extra.pkgName || 'left-pad') + ' #' + i,
      message: category === 'sast' ? SAST_TITLE : category === 'secret' ? 'A value matching this secret rule was detected. The matched value is redacted by Gitleaks and is never included in this report or shown in the panel.' : 'Prototype pollution in ' + (extra.pkgName || 'left-pad'),
      path: category === 'dependency' ? 'package-lock.json' : 'src/file-' + i + (category === 'secret' ? '.py' : '.js'),
      line: category === 'dependency' ? null : 10 + i,
      column: category === 'dependency' ? null : 2,
      severitySource: category === 'sast' ? 'Foxguard rule severity' : category === 'secret' ? 'Plugin policy: exposed credentials are rated Critical' : severity === 'unknown' ? 'No severity in OSV advisory data' : 'OSV advisory severity',
      tags: [],
    };
    if (category === 'sast') Object.assign(f, { evidence: 'exec(request.query.cmd) #' + i, remediation: 'Use an allowlist and execFile with argument arrays', cwe: ['CWE-78'], confidence: 0.91, context: [{ label: 'Source', text: 'HTTP query parameter · line 8' }, { label: 'Sink', text: 'child_process.exec · line 10' }], tags: ['security', 'injection'] });
    if (category === 'secret') Object.assign(f, { remediation: 'Rotate or revoke the exposed credential, remove it from the codebase, and purge it from version history if it was committed.' });
    if (category === 'dependency') Object.assign(f, {
      package: { name: (extra.pkgName || 'left-pad'), version: (extra.pkgVersion || '1.0.0'), ecosystem: 'npm', fixedVersion: (extra.fixed || '1.0.2'), fixedVersions: [(extra.fixed || '1.0.2')], manifest: 'package-lock.json' },
      aliases: ['CVE-2026-0001', 'RUSTSEC-2022-0013'],
      references: ['https://osv.dev/vulnerability/GHSA-m5pq-gvj9-9vr8-' + i, 'https://github.com/advisories/GHSA-m5pq'],
      cwe: ['CWE-400'],
      details: 'Detailed advisory text for finding ' + i + '.',
      remediation: 'Upgrade ' + (extra.pkgName || 'left-pad') + ' to ' + (extra.fixed || '1.0.2') + ' or later, then refresh the lockfile.',
      line: null, column: null,
    });
    return Object.assign(f, extra.override || {});
  }
  function buildScan(spec) {
    const findings = spec.findings || [];
    const scope = spec.scope || 'full';
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
    const byCategory = { sast: 0, secret: 0, dependency: 0 };
    for (const f of findings) { bySeverity[f.severity]++; byCategory[f.category]++; }
    const incomplete = !!spec.incomplete;
    const weights = { critical: 25, high: 12, medium: 4, low: 1, unknown: 4 };
    let score = 0, grade = null, status = 'incomplete', label = 'Incomplete scan';
    if (!incomplete) {
      let penalty = 0;
      for (const s of Object.keys(weights)) penalty += bySeverity[s] * weights[s];
      score = Math.max(0, 100 - penalty);
      grade = score >= 95 ? 'A' : score >= 85 ? 'B' : score >= 70 ? 'C' : score >= 50 ? 'D' : 'F';
      status = findings.length === 0 ? 'clean' : bySeverity.critical + bySeverity.high > 0 ? 'action' : 'review';
      label = status === 'clean' ? 'Clean for scanned scope' : status === 'action' ? 'Action needed' : 'Review recommended';
    }
    const runs = [
      { id: 'foxguard', name: 'Foxguard', role: 'sast', status: 'ok', version: '0.14.2', source: 'managed', durationMs: 850, findingCount: byCategory.sast, error: null },
      { id: 'gitleaks', name: 'Gitleaks', role: 'secret', status: spec.gitleaksMissing ? 'missing' : 'ok', version: '8.30.1', source: spec.gitleaksMissing ? 'none' : 'managed', durationMs: 120, findingCount: byCategory.secret, error: spec.gitleaksMissing ? 'Scanner is not installed.' : null },
    ];
    if (scope === 'full') runs.push({ id: 'osv-scanner', name: 'OSV-Scanner', role: 'dependency', status: 'ok', version: '2.8.1', source: 'managed', durationMs: 2100, findingCount: byCategory.dependency, error: null });
    return {
      ok: true, schemaVersion: 1, scanId: spec.id || ('scan-' + Math.random().toString(16).slice(2)), workspace: spec.workspace || 'test-root', scope,
      requestedTools: scope === 'full' ? ['foxguard', 'gitleaks', 'osv-scanner'] : ['foxguard', 'gitleaks'],
      startedAt: '2027-01-01T10:00:00.000Z', endedAt: '2027-01-01T10:00:03.000Z', durationMs: 3050,
      tools: runs,
      summary: { total: findings.length, bySeverity, byCategory, incomplete, truncated: !!spec.truncated, totalFound: findings.length },
      posture: { complete: !incomplete, score: incomplete ? null : score, grade: incomplete ? null : grade, status, label, scope },
      findings,
    };
  }
  const scanAFindings = [
    mkFinding(0, 'secret', 'critical', { override: { path: 'src/auth.py', line: 4, column: 1 } }),
    mkFinding(1, 'sast', 'high', { override: { path: 'src/app.js', line: 12, column: 3 } }),
    mkFinding(2, 'sast', 'high', { override: { path: 'src/util.js', line: 5 } }),
    mkFinding(3, 'sast', 'medium', { override: { path: 'src/render.js', line: 7 } }),
    mkFinding(4, 'sast', 'medium', { override: { path: 'src/db.js', line: 9 } }),
    mkFinding(5, 'dependency', 'unknown'),
    mkFinding(6, 'dependency', 'high', { pkgName: 'minimist', pkgVersion: '0.0.8', fixed: '0.2.4' }),
  ];
  for (let i = 7; i < 30; i++) scanAFindings.push(mkFinding(i, 'sast', 'low', { override: { path: 'src/low-' + String(i).padStart(2, '0') + '.js', line: i } }));
  scanAFindings.reverse();

  await (async () => {
    const ready = [];
    const installResolvers = [];
    const scanResolvers = [];
    const run = req => {
      const cmd = req.args[1];
      if (cmd === 'status') return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, platform: 'win32-x64', tools: toolList(ready) }), stderr: '' };
      if (cmd === 'install') return new Promise(resolve => installResolvers.push({ id: req.args[req.args.indexOf('--tool') + 1], resolve }));
      if (cmd === 'scan') return new Promise(resolve => scanResolvers.push({ resolve, req }));
      return { ok: false, code: 1, stdout: '', stderr: 'unexpected command' };
    };
    const app = boot({ run });
    const panel = app.panel;

    // registrations and metadata
    assert.equal(panel.id, 'main');
    assert.equal(panel.icon, 'security');
    assert.equal(panel.order, 18);
    assert.equal(panel.wide, true);
    assert.equal(panel.width, 560);
    assert.deepEqual(JSON.parse(JSON.stringify(panel.mobile)), { title: 'Security', order: 52, kind: 'tab', icon: 'security' });
    assert.equal(app.commands.length, 1);
    assert.equal(app.commands[0].id, 'open');
    assert.equal(app.commands[0].slash.name, 'security');
    app.commands[0].run();
    assert.deepEqual(app.ctl.opened, ['main']);
    assert.deepEqual(app.mcpTools.map(t => t.name), [
      'workspace_security_status',
      'workspace_security_scan',
      'workspace_security_findings',
      'workspace_security_suggestions',
      'workspace_security_open',
    ]);
    for (const t of app.mcpTools) {
      assert.ok(t.description.length > 40, t.name + ' has a description');
      assert.equal(t.inputSchema.type, 'object');
      assert.equal(t.inputSchema.additionalProperties, false);
      assert.equal(typeof t.call, 'function');
    }
    assert.equal(app.slots.length, 1);
    const slot = app.slots[0];
    assert.equal(slot.id, 'security-indicator');
    assert.equal(slot.at, 'session.header');
    assert.equal(slot.order, 12);
    assert.equal(slot.render(app.view), null, 'no indicator before any scan');

    // first open: status only, nothing scanned or installed
    panel.onFocus();
    let nodes = app.nodes();
    assert.ok(textOf(nodes).includes('Checking local scanners'));
    assert.equal(byKey(nodes, 'security-rescan').props.disabled, true);
    await app.settle();
    nodes = app.nodes();
    let calls = app.ctl.calls;
    assert.deepEqual(calls.map(c => c.cmd), ['status'], 'opening the panel must never scan or install');
    assert.equal(calls[0].program, 'node');
    assert.equal(calls[0].timeout, 45);
    assert.deepEqual(Array.from(calls[0].args.slice(0, 2)), ['/tmp/ws/workspace-security-helper-0.1.0/scripts/workspace-security.mjs', 'status']);
    assert.deepEqual(Array.from(calls[0].args.slice(-2)), ['--data-dir', '/data/ws-security']);
    assert.equal(app.ctl.writes.length, 1);
    assert.equal(app.ctl.writes[0].name, 'workspace-security-helper-0.1.0/scripts/workspace-security.mjs');
    assert.equal(app.ctl.writes[0].src, require(path.join(pluginDir, 'helper-source.js')));
    assert.deepEqual(JSON.parse(JSON.stringify(app.ctl.writes[0].opts)), { temp: true, createDirs: true });
    assert.ok(badgeTexts(nodes).includes('No scan yet'));
    assert.equal(byKey(nodes, 'security-tabs').props.value, 'overview');
    assert.deepEqual(Array.from(byKey(nodes, 'security-tabs').props.items, x => x.label), ['Overview', 'Code', 'Secrets', 'Deps', 'Suggestions', 'Tools (3 to install)']);
    assert.equal(nodes.some(x => x.props && typeof x.props.key === 'string' && x.props.key.startsWith('chip-')), false, 'tool status chips are not on the Overview tab');
    assert.equal(badgeTexts(nodes).some(t => /not installed/.test(t)), false, 'installed prerequisite status stays out of the main page');
    const placeholder = textOf(nodes);
    assert.ok(placeholder.includes('How a scan works'));
    assert.ok(placeholder.includes('Nothing runs automatically'));
    assert.ok(placeholder.includes('Report-only · nothing is edited, fixed or suppressed'));
    assert.ok(placeholder.includes('Install pinned scanners from the Tools tab'));
    assert.equal(nodes.some(x => x.type === 'button' && x.props.text === 'Scan workspace'), false, 'no scan button while tools are absent');
    assert.equal(btnK(nodes, 'scan-open-tools').props.disabled, false);

    // primary action leads to Tools when nothing is ready
    btn(nodes, 'Set up tools').props.onPress();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'security-tabs').props.value, 'tools');
    for (const id of Object.keys(PINS)) assert.equal(byKey(nodes, 'chip-' + id), undefined, 'tool status chips are gone; scanner cards live in Tools');
    for (const id of Object.keys(PINS)) {
      assert.ok(textOf(nodes).includes(PINS[id].name + ' v' + PINS[id].version));
      assert.equal(byKey(nodes, 'install-' + id).props.disabled, false);
      assert.equal(byKey(nodes, 'install-' + id).props.label.includes(PINS[id].name + ' v' + PINS[id].version), true);
    }
    assert.equal(badgeTexts(nodes).filter(t => t === 'Not installed').length, 3);
    assert.ok(textOf(nodes).includes('Apache-2.0 · 53.3 MB · offline'));
    assert.ok(textOf(nodes).includes('MIT · 8 MB · offline'));
    assert.ok(textOf(nodes).includes('Apache-2.0 · 61.2 MB · online lookup'));
    assert.equal(btn(nodes, 'Install all (122.5 MB)').props.disabled, false);
    assert.equal(byKey(nodes, 'security-privacy').props.open, false);
    assert.equal(flatten(byKey(nodes, 'security-privacy')).length, 1, 'privacy details stay behind the toggle');

    // single install: confirmation shows exact URL, asset, size, license, SHA-256 and target, then cancel
    byKey(nodes, 'install-foxguard').props.onPress();
    nodes = app.nodes();
    let confirm = byKey(nodes, 'install-confirm');
    assert.ok(confirm);
    let cflat = flatten(confirm);
    let ctext = textOf(cflat);
    assert.ok(ctext.includes(pinUrl('foxguard')));
    assert.ok(ctext.includes('Foxguard v0.14.2 · Apache-2.0 · 53.3 MB'));
    assert.equal(kvValue(cflat, 'Asset'), PINS.foxguard.file);
    assert.equal(kvValue(cflat, 'SHA-256'), PINS.foxguard.sha);
    assert.equal(kvValue(cflat, 'Installed to'), '/data/ws-security/security-tools/bin');
    assert.ok(ctext.includes('Nothing has been downloaded yet.'));
    assert.equal(byKey(nodes, 'install-gitleaks').props.disabled, true);
    assert.equal(byKey(nodes, 'install-all'), undefined);
    assert.equal(app.ctl.calls.filter(c => c.cmd === 'install').length, 0, 'planning never downloads');
    btn(nodes, 'Cancel').props.onPress();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'install-confirm'), undefined);
    assert.equal(app.ctl.calls.filter(c => c.cmd === 'install').length, 0);

    // install all: batch confirmation lists every URL and checksum
    btn(nodes, 'Install all (122.5 MB)').props.onPress();
    nodes = app.nodes();
    confirm = byKey(nodes, 'install-confirm');
    cflat = flatten(confirm);
    ctext = textOf(cflat);
    for (const id of Object.keys(PINS)) {
      assert.ok(ctext.includes(pinUrl(id)), id + ' url in confirmation');
      assert.ok(cflat.some(x => x.text === PINS[id].sha), id + ' full sha256 in confirmation');
    }
    assert.ok(badgeTexts(cflat).includes('≈ 122.5 MB'));
    btn(nodes, 'Download & install').props.onPress();
    await app.settle();
    nodes = app.nodes();
    assert.ok(textOf(nodes).includes('Installing Foxguard, Gitleaks and OSV-Scanner…'));
    assert.ok(byKey(nodes, 'install-progress'));
    assert.equal(byKey(nodes, 'tools-recheck').props.disabled, true);
    const installCalls = app.ctl.calls.filter(c => c.cmd === 'install');
    assert.equal(installCalls.length, 1);
    assert.equal(installCalls[0].timeout, 420);
    assert.deepEqual(Array.from(installCalls[0].args.slice(1, 4)), ['install', '--tool', 'foxguard']);
    let pendingInstall = installResolvers.shift();
    assert.equal(pendingInstall.id, 'foxguard');
    pendingInstall.resolve({ ok: true, code: 0, stdout: JSON.stringify({ ok: false, code: 'checksum_mismatch', error: 'Checksum mismatch for foxguard-windows-x86_64.exe: the download does not match the pinned SHA-256. Nothing was installed.' }), stderr: '' });
    await app.settle();
    nodes = app.nodes();
    assert.ok(textOf(nodes).includes('Checksum mismatch for foxguard-windows-x86_64.exe'));
    assert.equal(app.ctl.calls.filter(c => c.cmd === 'install').length, 1, 'a failed install stops the batch');
    assert.equal(app.ctl.calls.filter(c => c.cmd === 'status').length, 2, 'status is rechecked after an install attempt');
    assert.equal(byKey(nodes, 'installing'), undefined);
    assert.equal(badgeTexts(nodes).filter(t => t === 'Not installed').length, 3);

    // retry succeeds for all three
    btn(nodes, 'Install all (122.5 MB)').props.onPress();
    nodes = app.nodes();
    btn(nodes, 'Download & install').props.onPress();
    await app.settle();
    for (const id of ['foxguard', 'gitleaks', 'osv-scanner']) {
      const item = installResolvers.shift();
      assert.ok(item, 'pending install for ' + id);
      assert.equal(item.id, id);
      ready.push(id);
      item.resolve({ ok: true, code: 0, stdout: JSON.stringify({ ok: true, toolId: id, version: PINS[id].version }), stderr: '' });
      await app.settle(40);
    }
    await app.settle();
    nodes = app.nodes();
    assert.equal(app.ctl.calls.filter(c => c.cmd === 'status').length, 3);
    assert.ok(textOf(nodes).includes('Installed Foxguard, Gitleaks and OSV-Scanner. Run a scan when ready.'));
    assert.equal(badgeTexts(nodes).filter(t => t === 'Ready · pinned').length, 3);
    assert.equal(byKey(nodes, 'install-all'), undefined);
    for (const id of Object.keys(PINS)) assert.equal(byKey(nodes, 'install-' + id), undefined);
    assert.equal(nodes.filter(x => x.type === 'row' && x.children[0] && x.children[0].text === 'Path').length, 3);
    assert.ok(textOf(nodes).includes('Managed install · pinned v0.14.2 · verified SHA-256 at install'));

    // privacy section toggle
    let coll = byKey(nodes, 'security-privacy');
    assert.equal(coll.props.title, 'Privacy & scope');
    coll.props.onToggle({ open: true });
    nodes = app.nodes();
    coll = byKey(nodes, 'security-privacy');
    assert.equal(coll.props.open, true);
    const ptext = textOf(flatten(coll));
    assert.ok(ptext.includes('which sends package names, versions and ecosystems to api.osv.dev'));
    assert.ok(ptext.includes('Secret values are redacted by Gitleaks (--redact=100)'));
    assert.ok(ptext.includes('Report-only: nothing is edited, auto-fixed, committed, ignored or suppressed'));
    assert.ok(ptext.includes('/data/ws-security'));
    coll.props.onToggle({ open: false });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'security-privacy').props.open, false);
    assert.equal(flatten(byKey(nodes, 'security-privacy')).length, 1);

    // Overview: scope selection and scanning state
    byKey(nodes, 'security-tabs').props.onChange({ value: 'overview' });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'security-tabs').props.value, 'overview');
    assert.ok(textOf(nodes).includes('How a scan works'));
    assert.equal(byKey(nodes, 'scan-scope').props.value, 'local');
    assert.ok(textOf(nodes).includes('Dependency advisories are not checked.'));
    const scanBtn0 = btnK(nodes, 'scan-run');
    assert.equal(scanBtn0.props.text, 'Scan workspace');
    assert.equal(scanBtn0.props.disabled, false);
    assert.equal(scanBtn0.props.loading, false);
    assert.equal(scanBtn0.props.label.includes('local scope: code and secrets'), true);
    byKey(nodes, 'scan-scope').props.onChange({ value: 'full' });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'scan-scope').props.value, 'full');
    assert.ok(textOf(nodes).includes('sends package names and versions to api.osv.dev'));
    assert.equal(btnK(nodes, 'scan-run').props.label.includes('full scope: code, secrets and dependencies'), true);
    btnK(nodes, 'scan-run').props.onPress();
    await app.settle();
    nodes = app.nodes();
    const scanBtn1 = btnK(nodes, 'scan-run');
    assert.equal(scanBtn1.props.loading, true);
    assert.equal(scanBtn1.props.disabled, true);
    assert.equal(scanBtn1.props.text, 'Scanning…');
    assert.ok(byKey(nodes, 'scan-progress'));
    assert.ok(textOf(nodes).includes('Running Foxguard and Gitleaks, then querying OSV advisories…'));
    assert.ok(textOf(nodes).includes('Scanning workspace…'));
    assert.equal(byKey(nodes, 'security-rescan').props.disabled, true);
    const scanCall = app.ctl.calls.find(c => c.cmd === 'scan');
    assert.equal(scanCall.timeout, 600);
    assert.deepEqual(Array.from(scanCall.args.slice(1)), ['scan', '--workspace', 'test-root', '--scope', 'full', '--data-dir', '/data/ws-security']);
    scanResolvers.shift().resolve({ ok: true, code: 0, stdout: JSON.stringify(buildScan({ id: 'scan-a', findings: scanAFindings, scope: 'full' })) + '\n', stderr: '' });
    await app.settle();
    nodes = app.nodes();

    // posture summary, ribbon and metadata
    assert.equal(byKey(nodes, 'scan-progress'), undefined);
    assert.equal(byKey(nodes, 'posture-score').props.text, '4');
    assert.ok(badgeTexts(nodes).includes('Grade F'));
    assert.ok(badgeTexts(nodes).includes('Action needed'));
    assert.ok(badgeTexts(nodes).includes('Full scope'));
    assert.ok(byKey(nodes, 'severity-ribbon'));
    assert.ok(byKey(nodes, 'ribbon-critical'));
    assert.equal(byKey(nodes, 'ribbon-critical').props.fill, 'status-danger');
    for (const t of ['Critical 1', 'High 3', 'Medium 2', 'Low 23', 'Unrated 1']) assert.ok(textOf(nodes).includes(t), 'legend ' + t);
    const summaryText = textOf(nodes);
    assert.ok(summaryText.includes('3 of 3 scanners ran'));
    assert.match(summaryText, /3\.\d s/);
    assert.ok(summaryText.includes('2027-01-01 10:00'));
    assert.ok(summaryText.includes('Critical or high findings need attention before shipping.'));
    assert.ok(!summaryText.includes('Dependency advisories were not checked in this scan.'));
    assert.deepEqual(Array.from(byKey(nodes, 'security-tabs').props.items, x => x.label), ['Overview · 30', 'Code (27)', 'Secrets (1)', 'Deps (2)', 'Suggestions (30)', 'Tools']);
    assert.equal(nodes.some(x => x.props && typeof x.props.key === 'string' && x.props.key.startsWith('chip-')), false, 'no tool status chips after a scan on Overview');
    assert.equal(findingKeys(nodes).length, 0, 'finding cards live in their own tabs');
    assert.equal(byKey(nodes, 'tile-metric-code').props.text, '27');
    assert.equal(byKey(nodes, 'tile-metric-secrets').props.text, '1');
    assert.equal(byKey(nodes, 'tile-metric-dependencies').props.text, '2');
    assert.equal(byKey(nodes, 'tile-metric-suggestions').props.text, '30');
    assert.ok(badgeTexts(flatten(byKey(nodes, 'tile-code'))).includes('High'));
    assert.ok(badgeTexts(flatten(byKey(nodes, 'tile-secrets'))).includes('Critical'));
    assert.ok(badgeTexts(flatten(byKey(nodes, 'tile-dependencies'))).includes('High'));
    assert.ok(badgeTexts(flatten(byKey(nodes, 'tile-suggestions'))).includes('30 actions'));
    assert.ok(textOf(flatten(byKey(nodes, 'tile-code'))).includes('27 findings · highest High'));
    assert.ok(textOf(flatten(byKey(nodes, 'tile-suggestions'))).includes('Grouped fixes derived from these findings.'));

    // Code tab: SAST findings, order, pagination, severity filter and details
    byKey(nodes, 'security-tabs').props.onChange({ value: 'code' });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'security-tabs').props.value, 'code');
    assert.equal(byKey(nodes, 'findings-category'), undefined, 'no category filter inside a dedicated tab');
    assert.ok(textOf(nodes).includes('Code findings'));
    assert.ok(textOf(nodes).includes('Foxguard static analysis'));
    assert.deepEqual(Array.from(byKey(nodes, 'findings-severity').props.items, x => x.label), ['All', 'High', 'Medium', 'Low']);
    assert.deepEqual(findingKeys(nodes).slice(0, 6), ['f1', 'f2', 'f4', 'f3', 'f7', 'f8']);
    assert.equal(findingKeys(nodes).length, 25);
    const codeText = textOf(nodes);
    assert.ok(codeText.includes('Showing 25 of 27'));
    assert.ok(codeText.includes('27 findings'));
    const card1 = textOf(flatten(byKey(nodes, 'finding-f1')));
    assert.ok(card1.includes(SAST_TITLE + ' #1'));
    assert.ok(card1.includes('src/app.js:12:3'));
    assert.ok(card1.includes('foxguard · js/taint-command-injection-1'));
    assert.ok(card1.includes('SAST'));
    btn(nodes, 'Show more', 'Show more findings').props.onPress();
    nodes = app.nodes();
    assert.equal(findingKeys(nodes).length, 27);
    assert.equal(byKey(nodes, 'show-more'), undefined);
    assert.deepEqual(findingKeys(nodes).slice(-1), ['f29']);
    byKey(nodes, 'findings-severity').props.onChange({ value: 'high' });
    nodes = app.nodes();
    assert.deepEqual(findingKeys(nodes), ['f1', 'f2']);
    nodes.find(x => x.type === 'button' && x.props.key === 'toggle-f1').props.onPress();
    nodes = app.nodes();
    let dflat = flatten(byKey(nodes, 'details-f1'));
    assert.equal(kvValue(dflat, 'Snippet'), 'exec(request.query.cmd) #1');
    assert.equal(kvValue(dflat, 'Source'), 'HTTP query parameter · line 8');
    assert.equal(kvValue(dflat, 'Sink'), 'child_process.exec · line 10');
    assert.equal(kvValue(dflat, 'CWE'), 'CWE-78');
    assert.equal(kvValue(dflat, 'Confidence'), '91%');
    assert.equal(kvValue(dflat, 'Fix'), 'Use an allowlist and execFile with argument arrays');
    assert.equal(kvValue(dflat, 'Tags'), 'security, injection');
    assert.equal(kvValue(dflat, 'Severity'), 'High · Foxguard rule severity');
    assert.ok(textOf(flatten(byKey(nodes, 'finding-f1'))).includes('src/app.js:12:3'));

    // Secrets tab: redaction, severity reset and details
    byKey(nodes, 'security-tabs').props.onChange({ value: 'secrets' });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'findings-severity').props.value, 'all', 'severity filter resets when switching tabs');
    assert.deepEqual(Array.from(byKey(nodes, 'findings-severity').props.items, x => x.label), ['All', 'Critical']);
    assert.deepEqual(findingKeys(nodes), ['f0']);
    assert.ok(textOf(nodes).includes('Secret value redacted: Gitleaks runs with --redact=100'));
    const treeJson = JSON.stringify(nodes);
    assert.ok(!treeJson.includes('"a secret"') && !treeJson.includes('line containing secret'));
    const card0 = textOf(flatten(byKey(nodes, 'finding-f0')));
    assert.ok(card0.includes('Potential secret detected by rule generic-api-key-0'));
    assert.ok(card0.includes('src/auth.py:4:1'));
    assert.ok(card0.includes('gitleaks · generic-api-key-0'));
    let detailBtn = nodes.find(x => x.type === 'button' && x.props.key === 'toggle-f0');
    assert.equal(detailBtn.props.text, 'Details');
    assert.equal(detailBtn.props.pressed, false);
    assert.equal(detailBtn.props.label, 'Show details for Potential secret detected by rule generic-api-key-0');
    detailBtn.props.onPress();
    nodes = app.nodes();
    let details = byKey(nodes, 'details-f0');
    assert.ok(details);
    let dflat0 = flatten(details);
    assert.ok(textOf(dflat0).includes('A value matching this secret rule was detected'));
    assert.ok(textOf(dflat0).includes('Secret value redacted: Gitleaks runs with --redact=100'));
    assert.equal(kvValue(dflat0, 'Severity'), 'Critical · Plugin policy: exposed credentials are rated Critical');
    assert.equal(kvValue(dflat0, 'Tool'), 'gitleaks 8.30.1 · managed');
    assert.match(kvValue(dflat0, 'Fix'), /Rotate or revoke the exposed credential/);
    detailBtn = nodes.find(x => x.type === 'button' && x.props.key === 'toggle-f0');
    assert.equal(detailBtn.props.text, 'Hide');
    assert.equal(detailBtn.props.pressed, true);
    assert.equal(detailBtn.props.label, 'Hide details for Potential secret detected by rule generic-api-key-0');
    detailBtn.props.onPress();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'details-f0'), undefined);

    // Dependencies tab: advisories and package details
    byKey(nodes, 'security-tabs').props.onChange({ value: 'dependencies' });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'findings-severity').props.value, 'all');
    assert.deepEqual(Array.from(byKey(nodes, 'findings-severity').props.items, x => x.label), ['All', 'High', 'Unrated']);
    assert.deepEqual(findingKeys(nodes), ['f6', 'f5']);
    assert.ok(textOf(flatten(byKey(nodes, 'finding-f6'))).includes('minimist@0.0.8 → 0.2.4'));
    assert.ok(textOf(flatten(byKey(nodes, 'finding-f5'))).includes('left-pad@1.0.0 → 1.0.2'));
    byKey(nodes, 'findings-severity').props.onChange({ value: 'high' });
    nodes = app.nodes();
    assert.deepEqual(findingKeys(nodes), ['f6']);
    nodes.find(x => x.type === 'button' && x.props.key === 'toggle-f6').props.onPress();
    nodes = app.nodes();
    let dflatDep = flatten(byKey(nodes, 'details-f6'));
    assert.equal(kvValue(dflatDep, 'Package'), 'minimist@0.0.8 · npm');
    assert.equal(kvValue(dflatDep, 'Fixed in'), '0.2.4');
    assert.equal(kvValue(dflatDep, 'Manifest'), 'package-lock.json');
    assert.ok(kvValue(dflatDep, 'Aliases').includes('CVE-2026-0001'));
    assert.ok(kvValue(dflatDep, 'References').includes('https://osv.dev/vulnerability/GHSA-m5pq-gvj9-9vr8-6'));
    assert.equal(kvValue(dflatDep, 'CWE'), 'CWE-400');
    assert.match(kvValue(dflatDep, 'Fix'), /Upgrade minimist to 0\.2\.4/);
    assert.equal(kvValue(dflatDep, 'Severity'), 'High · OSV advisory severity');
    assert.equal(kvValue(dflatDep, 'Tool'), 'osv-scanner 2.8.1 · managed');

    // Suggestions tab: grouped fixes, pagination and jump to findings
    byKey(nodes, 'security-tabs').props.onChange({ value: 'suggestions' });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'security-tabs').props.value, 'suggestions');
    const sug0 = flatten(byKey(nodes, 'suggestion-0'));
    assert.ok(textOf(sug0).includes('Potential secret detected by rule generic-api-key-0'));
    assert.ok(textOf(sug0).includes('Rotate or revoke the exposed credential'));
    assert.ok(textOf(sug0).includes('src/auth.py:4'));
    assert.ok(badgeTexts(sug0).includes('Critical'));
    const sug1 = textOf(flatten(byKey(nodes, 'suggestion-1')));
    assert.ok(sug1.includes(SAST_TITLE + ' #1'));
    assert.ok(sug1.includes('Use an allowlist and execFile with argument arrays'));
    assert.ok(sug1.includes('src/app.js:12'));
    const sug3 = textOf(flatten(byKey(nodes, 'suggestion-3')));
    assert.ok(sug3.includes('Upgrade minimist 0.0.8 to 0.2.4 or later'));
    assert.ok(sug3.includes('minimist@0.0.8 → 0.2.4'));
    assert.ok(sug3.includes('GHSA-m5pq-gvj9-9vr8-6'));
    assert.ok(textOf(nodes).includes('Showing 10 of 30'));
    const suggestionCards = ns => ns.filter(x => x.props && typeof x.props.key === 'string' && /^suggestion-\d+$/.test(x.props.key)).length;
    assert.equal(suggestionCards(nodes), 10);
    btn(nodes, 'Show more', 'Show more suggestions').props.onPress();
    nodes = app.nodes();
    assert.ok(textOf(nodes).includes('Showing 20 of 30'));
    assert.equal(suggestionCards(nodes), 20);
    btn(nodes, 'Show more', 'Show more suggestions').props.onPress();
    nodes = app.nodes();
    assert.equal(suggestionCards(nodes), 30);
    assert.equal(byKey(nodes, 'show-more-suggestions'), undefined);
    byKey(nodes, 'suggestion-open-1').props.onPress();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'security-tabs').props.value, 'code');
    assert.deepEqual(findingKeys(nodes).slice(0, 2), ['f1', 'f2']);
    assert.equal(byKey(nodes, 'findings-severity').props.value, 'all');

    // session header indicator
    const ind = slot.render(app.view);
    assert.ok(ind);
    assert.equal(ind.props.role, 'button');
    assert.equal(ind.props.label, 'Open Workspace Security results');
    assert.equal(ind.props.help, 'Workspace security: 30 findings. Open results');
    const indFlat = flatten(ind);
    assert.ok(indFlat.some(x => x.text === '1 critical'));
    assert.equal(indFlat.find(x => x.type === 'icon').props.color, 'status-danger');
    ind.props.onPress();
    assert.deepEqual(app.ctl.opened, ['main', 'main']);

    // failed rescan from Overview keeps the last successful scan and labels it stale
    byKey(nodes, 'security-tabs').props.onChange({ value: 'overview' });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'posture-score').props.text, '4');
    btnK(nodes, 'scan-run').props.onPress();
    await app.settle();
    scanResolvers.shift().resolve({ ok: true, code: 0, stdout: JSON.stringify({ ok: false, code: 'internal_error', error: 'Scanner crashed hard' }) });
    await app.settle();
    nodes = app.nodes();
    let stale = byKey(nodes, 'scan-error');
    assert.ok(stale);
    let staleText = textOf(flatten(stale));
    assert.ok(staleText.includes('Latest scan failed'));
    assert.ok(staleText.includes('Scanner crashed hard'));
    assert.ok(staleText.includes('Showing the last successful scan from 2027-01-01 10:00.'));
    assert.equal(byKey(nodes, 'posture-score').props.text, '4', 'previous posture stays visible');
    assert.equal(byKey(nodes, 'tile-metric-code').props.text, '27', 'previous category summary stays visible');
    assert.equal(btnK(nodes, 'scan-run').props.loading, false);

    // helper timeout surfaces a clear message
    btnK(nodes, 'scan-run').props.onPress();
    await app.settle();
    scanResolvers.shift().resolve({ error: 'Timed out after 600s' });
    await app.settle();
    nodes = app.nodes();
    stale = byKey(nodes, 'scan-error');
    assert.ok(textOf(flatten(stale)).includes('The security helper timed out. Try again or narrow the workspace.'));
    assert.equal(byKey(nodes, 'posture-score').props.text, '4');

    // partial scan: score withheld, warning, indicator shows partial
    btnK(nodes, 'scan-run').props.onPress();
    await app.settle();
    const partialFindings = [
      mkFinding(1, 'sast', 'high', { override: { path: 'src/app.js', line: 12, column: 3 } }),
      mkFinding(6, 'dependency', 'high', { pkgName: 'minimist', pkgVersion: '0.0.8', fixed: '0.2.4' }),
    ];
    scanResolvers.shift().resolve({ ok: true, code: 0, stdout: JSON.stringify(buildScan({ id: 'scan-c', findings: partialFindings, scope: 'full', incomplete: true, gitleaksMissing: true })) });
    await app.settle();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'posture-score').props.text, '—');
    assert.ok(badgeTexts(nodes).includes('Incomplete scan'));
    assert.ok(!badgeTexts(nodes).some(t => /^Grade /.test(t)), 'no grade for an incomplete scan');
    const partialText = textOf(nodes);
    assert.ok(partialText.includes('Partial results. Gitleaks (not installed) did not run. Missing scanners are never treated as clean.'));
    assert.ok(partialText.includes('Score withheld: Gitleaks (not installed) did not finish.'));
    assert.equal(byKey(nodes, 'scan-error'), undefined, 'a completed partial scan clears the previous error banner');
    assert.deepEqual(Array.from(byKey(nodes, 'security-tabs').props.items, x => x.label), ['Overview · 2', 'Code (1)', 'Secrets (0)', 'Deps (1)', 'Suggestions (2)', 'Tools']);
    assert.equal(byKey(nodes, 'tile-metric-code').props.text, '1');
    assert.equal(byKey(nodes, 'tile-metric-secrets').props.text, '—');
    assert.equal(byKey(nodes, 'tile-metric-dependencies').props.text, '1');
    assert.ok(badgeTexts(flatten(byKey(nodes, 'tile-secrets'))).includes('Did not run'));
    assert.ok(textOf(flatten(byKey(nodes, 'tile-secrets'))).includes('Gitleaks did not finish; the scan is partial.'));
    assert.equal(findingKeys(nodes).length, 0, 'no finding cards on Overview');
    const indPartial = flatten(slot.render(app.view));
    assert.ok(indPartial.some(x => x.text === 'Partial · 2 high'));
    assert.equal(indPartial.find(x => x.type === 'icon').props.color, 'status-warning');

    // the failed scanner's tab is a partial-scan notice, never an empty/clean state
    byKey(nodes, 'security-tabs').props.onChange({ value: 'secrets' });
    nodes = app.nodes();
    const secretNotice = byKey(nodes, 'category-notice-secret');
    assert.ok(secretNotice);
    const secretNoticeText = textOf(flatten(secretNotice));
    assert.ok(secretNoticeText.includes('Gitleaks did not finish'));
    assert.ok(secretNoticeText.includes('Scanner is not installed.'));
    assert.ok(secretNoticeText.includes('Findings from this scanner are missing.'));
    assert.ok(badgeTexts(flatten(secretNotice)).includes('Partial scan'));
    assert.equal(byKey(nodes, 'category-empty-secret'), undefined, 'a failed scanner is never shown as clean');
    assert.equal(findingKeys(nodes).length, 0);

    byKey(nodes, 'security-tabs').props.onChange({ value: 'dependencies' });
    nodes = app.nodes();
    assert.deepEqual(findingKeys(nodes), ['f6']);
    assert.equal(byKey(nodes, 'category-notice-dependency'), undefined);

    byKey(nodes, 'security-tabs').props.onChange({ value: 'suggestions' });
    nodes = app.nodes();
    assert.ok(textOf(nodes).includes('This scan is partial: suggestions cover only the scanners that finished.'));
    const partialSug = textOf(flatten(byKey(nodes, 'suggestion-0')));
    assert.ok(partialSug.includes(SAST_TITLE + ' #1'));
    assert.ok(partialSug.includes('src/app.js:12'));

    // clean scan
    byKey(nodes, 'security-tabs').props.onChange({ value: 'overview' });
    nodes = app.nodes();
    btnK(nodes, 'scan-run').props.onPress();
    await app.settle();
    scanResolvers.shift().resolve({ ok: true, code: 0, stdout: JSON.stringify(buildScan({ id: 'scan-d', findings: [], scope: 'full' })) });
    await app.settle();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'posture-score').props.text, '100');
    assert.ok(badgeTexts(nodes).includes('Grade A'));
    assert.ok(badgeTexts(nodes).includes('Clean for scanned scope'));
    assert.equal(findingKeys(nodes).length, 0);
    const clean = byKey(nodes, 'clean-state');
    assert.ok(clean);
    const cleanFlat = flatten(clean);
    const cleanText = textOf(cleanFlat);
    assert.ok(cleanText.includes('No findings'));
    assert.ok(cleanText.includes('The scanners found no issues in the files and lockfiles they checked.'));
    assert.ok(kvValue(cleanFlat, 'Scanned').includes('Foxguard v0.14.2 (sast)'));
    assert.ok(kvValue(cleanFlat, 'Scanned').includes('Gitleaks v8.30.1 (secret)'));
    assert.ok(kvValue(cleanFlat, 'Scanned').includes('OSV-Scanner v2.8.1 (dependency)'));
    assert.equal(kvValue(cleanFlat, 'Not scanned'), undefined);
    assert.deepEqual(Array.from(byKey(nodes, 'security-tabs').props.items, x => x.label), ['Overview · 0', 'Code (0)', 'Secrets (0)', 'Deps (0)', 'Suggestions (0)', 'Tools']);
    assert.equal(byKey(nodes, 'tile-metric-code').props.text, '0');
    assert.ok(badgeTexts(flatten(byKey(nodes, 'tile-code'))).includes('None'));
    assert.ok(textOf(flatten(byKey(nodes, 'tile-suggestions'))).includes('Nothing suggested for these findings.'));
    assert.ok(badgeTexts(flatten(byKey(nodes, 'tile-suggestions'))).includes('None'));
    const indClean = flatten(slot.render(app.view));
    assert.ok(indClean.some(x => x.text === 'Clean'));
    assert.equal(indClean.find(x => x.type === 'icon').props.color, 'status-success');

    // clean tabs have explicit empty states
    byKey(nodes, 'security-tabs').props.onChange({ value: 'code' });
    nodes = app.nodes();
    assert.ok(byKey(nodes, 'category-empty-sast'));
    assert.ok(textOf(flatten(byKey(nodes, 'category-empty-sast'))).includes('Foxguard found no matching issues in the scanned source files.'));
    byKey(nodes, 'security-tabs').props.onChange({ value: 'secrets' });
    nodes = app.nodes();
    assert.ok(byKey(nodes, 'category-empty-secret'));
    assert.ok(textOf(flatten(byKey(nodes, 'category-empty-secret'))).includes('Gitleaks found no exposed credentials in the working tree.'));
    byKey(nodes, 'security-tabs').props.onChange({ value: 'dependencies' });
    nodes = app.nodes();
    assert.ok(byKey(nodes, 'category-empty-dependency'));
    byKey(nodes, 'security-tabs').props.onChange({ value: 'suggestions' });
    nodes = app.nodes();
    assert.ok(byKey(nodes, 'suggestions-empty'));
    assert.ok(textOf(nodes).includes('No findings in this scan, so there is nothing to act on.'));

    // switching workspace clears results, resets the tab but keeps the scope preference
    byKey(nodes, 'security-tabs').props.onChange({ value: 'overview' });
    const statusCallsBefore = app.ctl.calls.filter(c => c.cmd === 'status').length;
    app.ctl.dir = 'other-root';
    panel.onFocus();
    await app.settle();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'posture-score'), undefined);
    assert.ok(textOf(nodes).includes('other-root'));
    assert.ok(!textOf(nodes).includes('test-root'));
    assert.ok(textOf(nodes).includes('How a scan works'));
    assert.equal(byKey(nodes, 'security-tabs').props.value, 'overview');
    assert.deepEqual(Array.from(byKey(nodes, 'security-tabs').props.items, x => x.label), ['Overview', 'Code', 'Secrets', 'Deps', 'Suggestions', 'Tools']);
    assert.equal(byKey(nodes, 'scan-scope').props.value, 'full', 'scope preference survives a workspace change');
    assert.equal(byKey(nodes, 'severity-ribbon'), undefined);
    assert.equal(slot.render(app.view), null, 'indicator hides results from another workspace');
    assert.equal(app.ctl.calls.filter(c => c.cmd === 'status').length, statusCallsBefore + 1);
    assert.equal(app.ctl.calls.filter(c => c.cmd === 'scan').length, 5, 'workspace change never starts a scan');

    // Local-scope scan: dependencies are explicitly "not checked", never clean
    byKey(nodes, 'scan-scope').props.onChange({ value: 'local' });
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'scan-scope').props.value, 'local');
    btnK(nodes, 'scan-run').props.onPress();
    await app.settle();
    const localCall = app.ctl.calls.filter(c => c.cmd === 'scan')[5];
    assert.equal(localCall.timeout, 360);
    assert.deepEqual(Array.from(localCall.args.slice(1)), ['scan', '--workspace', 'other-root', '--scope', 'local', '--data-dir', '/data/ws-security']);
    scanResolvers.shift().resolve({ ok: true, code: 0, stdout: JSON.stringify(buildScan({
      id: 'scan-e', workspace: 'other-root', scope: 'local',
      findings: [
        mkFinding(0, 'secret', 'critical', { override: { path: 'src/auth.py', line: 4, column: 1 } }),
        mkFinding(1, 'sast', 'high', { override: { path: 'src/app.js', line: 12, column: 3 } }),
      ],
    })) });
    await app.settle();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'posture-score').props.text, '63');
    assert.ok(badgeTexts(nodes).includes('Grade D'));
    assert.ok(badgeTexts(nodes).includes('Code + secrets'));
    const localText = textOf(nodes);
    assert.ok(localText.includes('Code and secrets only. Dependency advisories were not checked in this scan.'));
    assert.deepEqual(Array.from(byKey(nodes, 'security-tabs').props.items, x => x.label), ['Overview · 2', 'Code (1)', 'Secrets (1)', 'Deps (0)', 'Suggestions (2)', 'Tools']);
    assert.equal(byKey(nodes, 'tile-metric-dependencies').props.text, '—');
    assert.ok(badgeTexts(flatten(byKey(nodes, 'tile-dependencies'))).includes('Not checked'));
    assert.ok(textOf(flatten(byKey(nodes, 'tile-dependencies'))).includes('Not checked in Local scope. Choose Full scope and scan again.'));

    byKey(nodes, 'security-tabs').props.onChange({ value: 'dependencies' });
    nodes = app.nodes();
    const depNotice = byKey(nodes, 'category-notice-dependency');
    assert.ok(depNotice);
    const depNoticeText = textOf(flatten(depNotice));
    assert.ok(depNoticeText.includes('Dependencies were not checked'));
    assert.ok(depNoticeText.includes('This scan used Local scope'));
    assert.ok(badgeTexts(flatten(depNotice)).includes('Local scope'));
    assert.equal(byKey(nodes, 'category-empty-dependency'), undefined, 'local scope is not shown as clean for dependencies');
    assert.equal(findingKeys(nodes).length, 0);
    btnK(nodes, 'deps-open-overview').props.onPress();
    nodes = app.nodes();
    assert.equal(byKey(nodes, 'security-tabs').props.value, 'overview');
    assert.equal(byKey(nodes, 'scan-scope').props.value, 'local');
  })();

  // ---------- MCP tools for the agent ----------
  {
    const ready = [];
    const scans = [];
    const run = req => {
      const cmd = req.args[1];
      if (cmd === 'status') return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, platform: 'win32-x64', tools: toolList(ready) }), stderr: '' };
      if (cmd === 'scan') return new Promise(resolve => scans.push({ resolve, req }));
      return { ok: false, code: 1, stdout: '', stderr: 'unexpected command' };
    };
    const appM = boot({ run });
    appM.ctl.dir = 'agent-root';
    appM.ctl.sessions = { 'ses-1': { directory: 'agent-root' }, 'ses-other': { directory: 'elsewhere-root' } };
    const tool = name => {
      const found = appM.mcpTools.find(t => t.name === name);
      assert.ok(found, 'missing MCP tool ' + name);
      return found;
    };
    const waitScan = async () => {
      for (let i = 0; i < 80 && !scans.length; i++) await Promise.resolve();
      const next = scans.shift();
      assert.ok(next, 'expected a scan call');
      return next;
    };

    // status: reports scanners and readiness, never installs
    let res = await tool('workspace_security_status').call({}, { sessionId: 'ses-1' });
    assert.equal(res.ok, true);
    assert.equal(res.platform, 'win32-x64');
    assert.deepEqual(Array.from(res.tools, t => t.id), ['foxguard', 'gitleaks', 'osv-scanner']);
    assert.equal(res.ready.local, false);
    assert.equal(res.ready.full, false);
    assert.deepEqual(Array.from(res.missing.local), ['foxguard', 'gitleaks']);
    assert.deepEqual(Array.from(res.missing.full), ['foxguard', 'gitleaks', 'osv-scanner']);
    assert.equal(res.tools[0].installable, true);
    assert.ok(res.note.includes('never download or install'));
    assert.equal(appM.ctl.calls[appM.ctl.calls.length - 1].cmd, 'status');
    assert.equal(appM.ctl.calls[appM.ctl.calls.length - 1].timeout, 45);

    // no workspace context -> a clear error
    appM.ctl.dir = '';
    await assert.rejects(() => tool('workspace_security_scan').call({ scope: 'local' }, { sessionId: 'ses-unknown' }), /No workspace folder/);
    await assert.rejects(() => tool('workspace_security_findings').call({}, {}), /No workspace folder/);
    appM.ctl.dir = 'agent-root';

    // scan (local): workspace comes from the session; timeout 360; returns posture, suggestions, top findings
    ready.push('foxguard', 'gitleaks');
    const scanPromise = tool('workspace_security_scan').call({ scope: 'local' }, { targetSessionId: 'ses-1' });
    let pending = await waitScan();
    assert.equal(pending.req.timeout, 360);
    assert.deepEqual(Array.from(pending.req.args.slice(1)), ['scan', '--workspace', 'agent-root', '--scope', 'local', '--data-dir', '/data/ws-security']);
    pending.resolve({ ok: true, code: 0, stdout: JSON.stringify(buildScan({
      id: 'agent-local', workspace: 'agent-root', scope: 'local',
      findings: [
        mkFinding(0, 'secret', 'critical', { override: { path: 'src/auth.py', line: 4, column: 1 } }),
        mkFinding(1, 'sast', 'high', { override: { path: 'src/app.js', line: 12, column: 3 } }),
      ],
    })) });
    let scanRes = await scanPromise;
    assert.equal(scanRes.ok, true);
    assert.equal(scanRes.workspace, 'agent-root');
    assert.equal(scanRes.scope, 'local');
    assert.equal(scanRes.posture.complete, true);
    assert.equal(scanRes.posture.score, 63);
    assert.equal(scanRes.posture.grade, 'D');
    assert.equal(scanRes.summary.total, 2);
    assert.deepEqual(Array.from(scanRes.notChecked), ['dependency']);
    assert.equal(scanRes.tools.length, 2);
    assert.equal(scanRes.suggestionCount, 2);
    assert.equal(scanRes.suggestions.length, 2);
    assert.equal(scanRes.suggestions[0].category, 'secret');
    assert.equal(scanRes.suggestions[0].severity, 'critical');
    assert.deepEqual(Array.from(scanRes.suggestions[0].locations), ['src/auth.py:4']);
    assert.equal(scanRes.suggestions[1].category, 'sast');
    assert.equal(scanRes.suggestions[1].action, 'Use an allowlist and execFile with argument arrays');
    assert.equal(scanRes.topFindings.length, 2);
    assert.equal(scanRes.topFindings[0].id, 'f0');
    assert.equal(scanRes.topFindings[0].fix, 'Rotate or revoke the exposed credential, remove it from the codebase, and purge it from version history if it was committed.');
    const scanJson = JSON.stringify(scanRes);
    assert.ok(!scanJson.includes('line containing secret') && !scanJson.includes('"a secret"'));

    // findings reuse the cached scan for the same workspace (no new process call)
    let findRes = await tool('workspace_security_findings').call({ category: 'sast', details: true }, { sessionId: 'ses-1' });
    assert.equal(findRes.ok, true);
    assert.equal(findRes.fromCache, true);
    assert.equal(findRes.total, 2);
    assert.equal(findRes.matched, 1);
    assert.equal(findRes.returned, 1);
    assert.equal(findRes.findings[0].id, 'f1');
    assert.equal(findRes.findings[0].fix, 'Use an allowlist and execFile with argument arrays');
    assert.equal(findRes.findings[0].message, SAST_TITLE);
    assert.equal(findRes.findings[0].evidence, 'exec(request.query.cmd) #1');
    assert.equal(findRes.findings[0].cwe[0], 'CWE-78');
    assert.equal(findRes.findings[0].confidence, 0.91);
    assert.deepEqual(Array.from(findRes.notChecked), ['dependency']);
    assert.equal(scans.length, 0, 'cached scan is reused without running another scan');

    // secrets: detail projection never carries secret material
    findRes = await tool('workspace_security_findings').call({ category: 'secret', details: true }, { sessionId: 'ses-1' });
    assert.equal(findRes.matched, 1);
    assert.equal(findRes.findings[0].id, 'f0');
    assert.equal(findRes.findings[0].evidence, undefined, 'no evidence field for secrets');
    assert.ok(!JSON.stringify(findRes).includes('line containing secret') && !JSON.stringify(findRes).includes('"a secret"'));
    assert.match(findRes.findings[0].fix, /Rotate or revoke the exposed credential/);

    // severity filter, limit and invalid arguments
    findRes = await tool('workspace_security_findings').call({ severity: 'critical' }, { sessionId: 'ses-1' });
    assert.equal(findRes.matched, 1);
    assert.equal(findRes.findings[0].id, 'f0');
    findRes = await tool('workspace_security_findings').call({ limit: 1 }, { sessionId: 'ses-1' });
    assert.equal(findRes.returned, 1);
    assert.equal(findRes.matched, 2);
    assert.ok(findRes.note.includes('Showing 1 of 2 matching findings'));
    await assert.rejects(() => tool('workspace_security_findings').call({ category: 'nope' }, { sessionId: 'ses-1' }), /Invalid category/);
    await assert.rejects(() => tool('workspace_security_findings').call({ severity: 'severe' }, { sessionId: 'ses-1' }), /Invalid severity/);
    await assert.rejects(() => tool('workspace_security_findings').call({ limit: 0 }, { sessionId: 'ses-1' }), /Invalid limit/);
    await assert.rejects(() => tool('workspace_security_scan').call({ scope: 'everything' }, { sessionId: 'ses-1' }), /Invalid scope/);

    // asking for a different scope runs a fresh scan and updates the cache
    const dupFindings = [
      mkFinding(10, 'sast', 'medium', { override: { ruleId: 'js/xss', remediation: 'Escape output', title: 'XSS sink', path: 'src/a.js', line: 3 } }),
      mkFinding(11, 'sast', 'high', { override: { ruleId: 'js/xss', remediation: 'Escape output', title: 'XSS sink', path: 'src/b.js', line: 9 } }),
      mkFinding(12, 'secret', 'critical', { override: { ruleId: 'generic-api-key', path: 'src/c.py', line: 2 } }),
      mkFinding(13, 'secret', 'critical', { override: { ruleId: 'generic-api-key', path: 'src/d.py', line: 5 } }),
      mkFinding(14, 'dependency', 'high', { pkgName: 'minimist', pkgVersion: '0.0.8', fixed: '0.2.4', override: { ruleId: 'GHSA-1' } }),
      mkFinding(15, 'dependency', 'high', { pkgName: 'minimist', pkgVersion: '0.0.8', fixed: '0.2.4', override: { ruleId: 'GHSA-2' } }),
    ];
    const fullScan = buildScan({ id: 'agent-full', workspace: 'agent-root', scope: 'full', findings: dupFindings });
    const fullPromise = tool('workspace_security_findings').call({ scope: 'full' }, { sessionId: 'ses-1' });
    pending = await waitScan();
    assert.equal(pending.req.timeout, 600);
    assert.deepEqual(Array.from(pending.req.args.slice(1, 6)), ['scan', '--workspace', 'agent-root', '--scope', 'full']);
    pending.resolve({ ok: true, code: 0, stdout: JSON.stringify(fullScan) });
    findRes = await fullPromise;
    assert.equal(findRes.fromCache, false);
    assert.equal(findRes.scope, 'full');
    assert.equal(findRes.notChecked, undefined);
    assert.equal(findRes.matched, 6);

    // suggestions: grouped by rule / package, sorted by severity, reused from cache
    let sugRes = await tool('workspace_security_suggestions').call({}, { sessionId: 'ses-1' });
    assert.equal(sugRes.ok, true);
    assert.equal(sugRes.fromCache, true);
    assert.equal(sugRes.scope, 'full');
    assert.equal(sugRes.total, 3);
    assert.equal(sugRes.returned, 3);
    assert.equal(sugRes.incomplete, false);
    assert.ok(sugRes.note.includes('Report-only'));
    assert.equal(sugRes.suggestions[0].category, 'secret');
    assert.equal(sugRes.suggestions[0].severity, 'critical');
    assert.equal(sugRes.suggestions[0].count, 2);
    assert.equal(sugRes.suggestions[0].title, 'Potential secret detected by rule generic-api-key-12');
    assert.deepEqual(Array.from(sugRes.suggestions[0].findingIds), ['f12', 'f13']);
    assert.deepEqual(Array.from(sugRes.suggestions[0].locations), ['src/c.py:2', 'src/d.py:5']);
    assert.equal(sugRes.suggestions[1].category, 'sast');
    assert.equal(sugRes.suggestions[1].severity, 'high');
    assert.equal(sugRes.suggestions[1].count, 2);
    assert.equal(sugRes.suggestions[1].action, 'Escape output');
    assert.deepEqual(Array.from(sugRes.suggestions[1].locations), ['src/a.js:3', 'src/b.js:9']);
    assert.deepEqual(Array.from(sugRes.suggestions[1].findingIds), ['f10', 'f11']);
    assert.equal(sugRes.suggestions[2].category, 'dependency');
    assert.equal(sugRes.suggestions[2].package, 'minimist');
    assert.equal(sugRes.suggestions[2].version, '0.0.8');
    assert.equal(sugRes.suggestions[2].fixedVersion, '0.2.4');
    assert.equal(sugRes.suggestions[2].count, 2);
    assert.deepEqual(Array.from(sugRes.suggestions[2].advisories), ['GHSA-1', 'GHSA-2']);
    assert.ok(sugRes.suggestions[2].title.includes('Upgrade minimist 0.0.8 to 0.2.4 or later'));
    assert.equal(scans.length, 0);

    // suggestion limit and refresh (refresh keeps the cached scan's full scope)
    sugRes = await tool('workspace_security_suggestions').call({ limit: 1 }, { sessionId: 'ses-1' });
    assert.equal(sugRes.returned, 1);
    assert.equal(sugRes.more, 2);
    const refreshPromise = tool('workspace_security_suggestions').call({ limit: 1, refresh: true }, { sessionId: 'ses-1' });
    pending = await waitScan();
    assert.equal(pending.req.args[pending.req.args.indexOf('--scope') + 1], 'full');
    pending.resolve({ ok: true, code: 0, stdout: JSON.stringify(fullScan) });
    sugRes = await refreshPromise;
    assert.equal(sugRes.fromCache, false);
    assert.equal(sugRes.more, 2);

    // a partial scan from the helper is surfaced as partial, with score withheld
    const partialPromise = tool('workspace_security_scan').call({ scope: 'full' }, { sessionId: 'ses-1' });
    pending = await waitScan();
    pending.resolve({ ok: true, code: 0, stdout: JSON.stringify(buildScan({
      id: 'agent-partial', workspace: 'agent-root', scope: 'full', incomplete: true, gitleaksMissing: true,
      findings: [mkFinding(1, 'sast', 'high')],
    })) });
    scanRes = await partialPromise;
    assert.equal(scanRes.posture.complete, false);
    assert.equal(scanRes.posture.score, null);
    assert.equal(scanRes.posture.grade, null);
    assert.equal(scanRes.summary.incomplete, true);
    assert.ok(scanRes.note.includes('Scan is partial'));
    assert.equal(scanRes.topFindings[0].id, 'f1');

    // helper errors reject with a readable message
    const failPromise = tool('workspace_security_scan').call({ scope: 'local' }, { sessionId: 'ses-1' });
    pending = await waitScan();
    pending.resolve({ ok: true, code: 0, stdout: JSON.stringify({ ok: false, code: 'invalid_workspace', error: 'Workspace folder does not exist.' }) });
    await assert.rejects(() => failPromise, /Workspace folder does not exist\./);

    // open: switches tab, opens the panel, never scans or installs
    await assert.rejects(() => tool('workspace_security_open').call({ tab: 'findings' }), /Invalid tab/);
    const openRes = await tool('workspace_security_open').call({ tab: 'suggestions' });
    assert.equal(openRes.ok, true);
    assert.equal(openRes.tab, 'suggestions');
    assert.equal(openRes.workspace, 'agent-root');
    assert.equal(appM.ctl.opened[appM.ctl.opened.length - 1], 'main');
    let mnodes = appM.nodes();
    await appM.settle();
    mnodes = appM.nodes();
    assert.equal(byKey(mnodes, 'security-tabs').props.value, 'suggestions');
    assert.equal(byKey(mnodes, 'no-scan-suggestions').props.key, 'no-scan-suggestions');
    assert.ok(textOf(mnodes).includes('Run a scan from Overview to see results here.'));
    assert.ok(textOf(mnodes).includes('Report-only · nothing is edited, fixed or suppressed'));
    assert.equal(scans.length, 0, 'opening never starts a scan');
    btnK(mnodes, 'go-overview').props.onPress();
    mnodes = appM.nodes();
    assert.equal(byKey(mnodes, 'security-tabs').props.value, 'overview');
    assert.ok(textOf(mnodes).includes('How a scan works'));

    // an agent scan for the workspace shown in the panel updates the panel
    const cleanPromise = tool('workspace_security_scan').call({ scope: 'full' }, { sessionId: 'ses-1' });
    pending = await waitScan();
    pending.resolve({ ok: true, code: 0, stdout: JSON.stringify(buildScan({ id: 'agent-clean', workspace: 'agent-root', scope: 'full', findings: [] })) });
    scanRes = await cleanPromise;
    assert.equal(scanRes.posture.score, 100);
    mnodes = appM.nodes();
    assert.equal(byKey(mnodes, 'posture-score').props.text, '100');
    assert.ok(byKey(mnodes, 'clean-state'));
    assert.deepEqual(Array.from(byKey(mnodes, 'security-tabs').props.items, x => x.label), ['Overview · 0', 'Code (0)', 'Secrets (0)', 'Deps (0)', 'Suggestions (0)', 'Tools (1 to install)']);
    assert.equal(mnodes.some(x => x.props && typeof x.props.key === 'string' && x.props.key.startsWith('chip-')), false, 'Overview never shows tool chips');
    assert.equal(scans.length, 0);
    assert.equal(appM.ctl.calls.every(c => c.cmd !== 'install'), true, 'MCP tools never install or download anything');
    assert.ok(appM.ctl.calls.some(c => c.cmd === 'scan'));
    assert.ok(appM.mcpTools.every(t => t.call.length >= 0));
  }

  // helper failures, recovery, and the composer folder fallback
  {
    let healthy = false;
    const app2 = boot({ run: () => healthy
      ? { ok: true, code: 0, stdout: JSON.stringify({ ok: true, platform: 'win32-x64', tools: toolList([]) }), stderr: '' }
      : { error: 'spawn node ENOENT' } });
    app2.ctl.dir = '';
    app2.ctl.composerDir = 'composer-root';
    app2.panel.onFocus();
    await app2.settle();
    let n2 = app2.nodes();
    assert.deepEqual(app2.ctl.calls.map(c => c.program), ['node', 'C:\\Program Files\\nodejs\\node.exe'], 'both node candidates were tried');
    assert.ok(textOf(n2).includes('composer-root'), 'falls back to the composer folder');
    assert.ok(textOf(n2).includes('Scanner status unavailable'));
    assert.ok(badgeTexts(n2).includes('Helper error'));
    assert.ok(textOf(n2).includes('Could not start Node.js (spawn node ENOENT)'));
    healthy = true;
    btn(n2, 'Recheck tools').props.onPress();
    await app2.settle();
    n2 = app2.nodes();
    assert.equal(badgeTexts(n2).includes('Helper error'), false);
    assert.ok(badgeTexts(n2).includes('No scan yet'));
    assert.ok(textOf(n2).includes('How a scan works'));
  }
  {
    const app3 = boot({ run: () => ({ ok: true, code: 0, stdout: JSON.stringify({ ok: true, platform: 'win32-x64', tools: toolList([]) }), stderr: '' }) });
    app3.ctl.dir = '';
    app3.ctl.composerDir = '';
    app3.panel.onFocus();
    await app3.settle();
    const n3 = app3.nodes();
    assert.ok(textOf(n3).includes('Open a workspace session to scan its files.'));
    assert.ok(textOf(n3).includes('No workspace folder'));
    assert.equal(byKey(n3, 'security-rescan').props.disabled, true);
    assert.equal(n3.some(x => x.type === 'button' && x.props.key === 'scan-run'), false);
    assert.equal(app3.ctl.calls.length, 0, 'no helper call without a workspace');
    assert.equal(app3.slots[0].render(app3.view), null);
  }
  {
    // a helper file left by an earlier plugin activation must not block the new
    // activation: when the stable name is refused, a fresh name is written
    const app4 = boot({
      write: (name, _src, _opts, ctl) => ctl.writes.length === 1
        ? { ok: false, error: 'EEXIST: file already exists' }
        : { ok: true },
      run: req => {
        if (req.args[0] === '-e') return { ok: false, code: 1, error: 'node unavailable' };
        return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, platform: 'win32-x64', tools: toolList([]) }), stderr: '' };
      },
    });
    app4.panel.onFocus();
    await app4.settle();
    const n4 = app4.nodes();
    assert.equal(app4.ctl.writes.length, 2, 'stable name tried first, then a fresh name');
    assert.equal(app4.ctl.writes[0].name, 'workspace-security-helper-0.1.0/scripts/workspace-security.mjs');
    assert.match(app4.ctl.writes[1].name, /^workspace-security-helper-0\.1\.0\/scripts\/workspace-security-[a-z0-9]+-[a-z0-9]+\.mjs$/);
    assert.equal(app4.ctl.writes[1].opts.temp, true);
    const n4HelperCalls = app4.ctl.calls.filter(c => c.args[0] !== '-e');
    assert.equal(n4HelperCalls.length, 1, 'status runs through the fresh helper path');
    assert.equal(n4HelperCalls[0].args[0], '/tmp/ws/' + app4.ctl.writes[1].name);
    assert.equal(textOf(n4).includes('Could not prepare'), false);
    assert.ok(badgeTexts(n4).includes('No scan yet'));
  }
  {
    // plugin-data API refuses the write (quota exceeded by scanner binaries):
    // the helper is written with Node instead and the panel keeps working
    const app4b = boot({
      write: () => ({ ok: false, error: 'plugin data quota (64 MiB combined) exceeded' }),
      run: req => {
        if (req.args[0] === '-e') {
          assert.equal(req.args[1].includes('process.argv[2]'), true, 'payload travels as an argument, not an env var');
          assert.equal(req.args[3], require(path.join(pluginDir, 'helper-packed.js')));
          assert.equal(req.env, undefined);
          return { ok: true, code: 0, stdout: '', stderr: '' };
        }
        return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, platform: 'win32-x64', tools: toolList([]) }), stderr: '' };
      },
    });
    app4b.panel.onFocus();
    await app4b.settle();
    const n4b = app4b.nodes();
    assert.equal(app4b.ctl.calls.length, 2, 'node wrote the helper, then ran status through it');
    assert.equal(app4b.ctl.calls[0].args[0], '-e');
    assert.equal(app4b.ctl.calls[0].args[2], '/tmp/ws/workspace-security-helper-0.1.0/scripts/workspace-security.mjs');
    assert.equal(app4b.ctl.calls[0].timeout, 30);
    assert.equal(app4b.ctl.calls[1].cmd, 'status');
    assert.equal(app4b.ctl.calls[1].args[0], '/tmp/ws/workspace-security-helper-0.1.0/scripts/workspace-security.mjs');
    assert.ok(textOf(n4b).includes('How a scan works'));
    assert.equal(textOf(n4b).includes('Could not prepare'), false);
    assert.ok(badgeTexts(n4b).includes('No scan yet'));
    // Tools tab shows helper diagnostics and a repair action that writes directly with Node
    byKey(n4b, 'security-tabs').props.onChange({ value: 'tools' });
    let n4bTools = app4b.nodes();
    assert.equal(byKey(n4bTools, 'security-helper').props.open, false, 'helper diagnostics stay behind the toggle');
    byKey(n4bTools, 'security-helper').props.onToggle({ open: true });
    n4bTools = app4b.nodes();
    const helperPanel = flatten(byKey(n4bTools, 'security-helper'));
    assert.ok(badgeTexts(helperPanel).includes('Node fallback'));
    assert.ok(byKey(n4bTools, 'helper-repair').props.label.includes('Node'));
    const callsBefore = app4b.ctl.calls.length;
    const writesBefore = app4b.ctl.writes.length;
    byKey(n4bTools, 'helper-repair').props.onPress();
    await app4b.settle();
    assert.equal(app4b.ctl.writes.length, writesBefore, 'repair prefers Node and does not retry the refused runtime write first');
    assert.equal(app4b.ctl.calls[callsBefore].args[0], '-e');
    assert.equal(app4b.ctl.calls[callsBefore + 1].cmd, 'status');
    assert.ok(badgeTexts(flatten(byKey(app4b.nodes(), 'security-helper'))).includes('Node fallback'));
    // the node-written helper is the real script: the packed copy round-trips
    const zlib = require('node:zlib');
    const packed = require(path.join(pluginDir, 'helper-packed.js'));
    const source = require(path.join(pluginDir, 'helper-source.js'));
    assert.equal(zlib.gunzipSync(Buffer.from(packed, 'base64')).toString('utf8'), source);
  }
  {
    // every write attempt failing surfaces the runtime's reason instead of a generic message
    const app5 = boot({
      write: () => ({ ok: false, error: 'EACCES: permission denied' }),
      run: req => {
        if (req.args[0] === '-e') return { ok: false, code: 1, error: 'node write failed' };
        throw new Error('should not run the helper');
      },
    });
    app5.panel.onFocus();
    await app5.settle();
    const n5 = app5.nodes();
    assert.equal(app5.ctl.writes.length, 3, 'stable temp name, fresh temp name, then plugin data dir');
    assert.deepEqual(app5.ctl.writes.map(w => w.opts.temp), [true, true, false]);
    assert.equal(app5.ctl.calls.filter(c => c.args[0] !== '-e').length, 0, 'no helper process starts when the helper cannot be written');
    const failText = textOf(n5);
    assert.ok(failText.includes('Could not prepare the workspace security helper'));
    assert.ok(failText.includes('EACCES: permission denied'));
    assert.ok(failText.includes('node write failed'));
    assert.ok(badgeTexts(n5).includes('Helper error'));
  }

  console.log('PASS workspace-security: ' + passed + ' helper checks and all panel flows (registration, tools setup with confirmation, scan lifecycle, filters, details, pagination, redaction, indicator, stale/partial/clean states, workspace reset)');
})().catch(err => { console.error(err); process.exitCode = 1; });
