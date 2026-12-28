import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const HTML_PATH = path.join(REPO_ROOT, 'IntuneLens.html');
const HTML_SOURCE = fs.readFileSync(HTML_PATH, 'utf8');

function extractExecutableScripts(html) {
  const blocks = [];
  const re = /<script([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[1] || '';
    const body = (m[2] || '').trim();
    if (/type\s*=\s*["']application\/json["']/i.test(attrs)) continue;
    if (body) blocks.push(body);
  }
  return blocks;
}

const EXEC_SCRIPTS = extractExecutableScripts(HTML_SOURCE);
const APP_SCRIPT_NO_INIT = (EXEC_SCRIPTS.length > 1 ? EXEC_SCRIPTS.slice(1).join('\n') : EXEC_SCRIPTS[0] || '')
  .replace(/\binit\(\);\s*$/, '');

function createViewerSandbox(initialPayload) {
  const rawJson = typeof initialPayload === 'string' ? initialPayload : JSON.stringify(initialPayload);
  const mkEl = (tag) => ({
    tagName: String(tag || 'DIV').toUpperCase(),
    id: '',
    className: '',
    textContent: '',
    innerHTML: '',
    outerHTML: '',
    value: '',
    checked: true,
    hidden: false,
    disabled: false,
    inert: false,
    open: false,
    tabIndex: -1,
    scrollTop: 0,
    offsetParent: {},
    isConnected: true,
    dataset: {},
    options: [],
    selectedOptions: [{ textContent: 'Category', value: 'Category' }],
    children: [],
    childNodes: [],
    style: { setProperty() {}, display: '', flex: '', cssText: '' },
    classList: {
      _s: new Set(),
      add(...args) { for (const c of args) this._s.add(c); },
      remove(...args) { for (const c of args) this._s.delete(c); },
      toggle(c, f) { const on = f === undefined ? !this._s.has(c) : Boolean(f); if (on) this._s.add(c); else this._s.delete(c); return on; },
      contains(c) { return this._s.has(c); }
    },
    setAttribute(k, v) { this[k] = String(v); },
    removeAttribute(k) { delete this[k]; },
    getAttribute(k) { return k in this ? String(this[k]) : ''; },
    hasAttribute(k) { return k in this; },
    appendChild(ch) {
      if (ch && ch.tagName === 'FRAGMENT') {
        for (const item of ch.children) { this.children.push(item); this.childNodes.push(item); }
      } else if (ch) {
        this.children.push(ch); this.childNodes.push(ch);
        if (this.tagName === 'SELECT' && ch.tagName === 'OPTION') this.options.push(ch);
      }
      return ch;
    },
    add(opt) {
      if (opt) { this.options.push(opt); this.children.push(opt); this.childNodes.push(opt); }
    },
    replaceChildren() { this.children = []; this.childNodes = []; this.options = []; this.innerHTML = ''; },
    insertAdjacentHTML(_pos, h) { this.innerHTML += String(h || ''); },
    prepend(ch) { if (ch) { this.children.unshift(ch); this.childNodes.unshift(ch); } },
    _qs: {},
    _listeners: {},
    querySelector(sel) {
      if (!this._qs[sel]) this._qs[sel] = mkEl(sel);
      return this._qs[sel];
    },
    querySelectorAll() { return []; },
    closest() { return null; },
    contains() { return false; },
    addEventListener(ev, fn) {
      if (!this._listeners[ev]) this._listeners[ev] = [];
      this._listeners[ev].push(fn);
    },
    click() {
      for (const fn of (this._listeners.click || [])) {
        fn({ preventDefault() {}, stopPropagation() {}, target: this });
      }
    },
    getBoundingClientRect() { return { height: 48, width: 1200, left: 0, right: 1200, top: 0, bottom: 48 }; },
    getClientRects() { return [{ width: 100, height: 20 }]; },
    getAnimations() { return []; },
    focus() {},
    select() {},
    setSelectionRange() {},
    scrollIntoView() {},
    showModal() { this.open = true; },
    close() { this.open = false; },
    remove() {}
  });

  function Option(text, value) {
    const o = mkEl('OPTION');
    o.textContent = String(text == null ? '' : text);
    o.value = String(value === undefined ? o.textContent : value);
    return o;
  }

  const els = {};
  const selectIds = new Set(['devSel', 'groupBy', 'cmpA', 'cmpB', 'aiMode', 'aiScope', 'aiLimit', 'aiPart', 'aiStart', 'aiEnd', 'mobileSort']);
  const getEl = (id) => {
    if (id === 'reportData') return { textContent: rawJson };
    if (!els[id]) {
      const el = mkEl(selectIds.has(id) ? 'SELECT' : 'DIV');
      el.id = id;
      if (id === 'groupBy') {
        ['', 'Category', 'PolicyName', 'FamilyLabel'].forEach(v => el.add(new Option(v || 'None', v)));
      }
      if (id === 'aiMode') {
        ['Full', 'Troubleshooting', 'Security', 'Changes'].forEach(m => el.add(new Option(m, m)));
        el.value = 'Full';
      }
      if (id === 'aiScope') {
        el.add(new Option('Current filtered view', 'filtered'));
        el.add(new Option('Current scope', 'current'));
        el.add(new Option('All scopes', 'all'));
        el.value = 'current';
      }
      if (id === 'aiLimit') el.value = '32000';
      if (id === 'aiMask') el.checked = true;
      if (id === 'cmpChangesOnly') el.checked = true;
      els[id] = el;
    }
    return els[id];
  };

  const qsMap = {};
  const lsMap = new Map();
  const localStorage = {
    getItem: k => (lsMap.has(String(k)) ? lsMap.get(String(k)) : null),
    setItem: (k, v) => { lsMap.set(String(k), String(v)); },
    removeItem: k => { lsMap.delete(String(k)); },
    clear: () => { lsMap.clear(); }
  };

  const documentObj = {
    title: '',
    getElementById: getEl,
    documentElement: mkEl('HTML'),
    body: mkEl('BODY'),
    activeElement: mkEl('BODY'),
    createElement: t => mkEl(t),
    createDocumentFragment: () => mkEl('FRAGMENT'),
    querySelector(sel) {
      if (sel === '#tblSettings tbody') return getEl('__tblSettingsTbody');
      if (sel === '#tblPolicies tbody') return getEl('__tblPoliciesTbody');
      if (sel === '#tblApps tbody') return getEl('__tblAppsTbody');
      if (sel === '#tblAppConfigs tbody') return getEl('__tblAppConfigsTbody');
      if (sel === '#tblConflicts tbody') return getEl('__tblConflictsTbody');
      if (sel === '#tblCompare tbody') return getEl('__tblCompareTbody');
      if (!qsMap[sel]) qsMap[sel] = mkEl('DIV');
      return qsMap[sel];
    },
    querySelectorAll() { return []; },
    addEventListener() {},
    contains() { return true; },
    execCommand() { return true; }
  };

  const locationObj = { href: 'file:///report.html', hash: '' };
  const historyObj = {
    pushState(_s, _t, u) { if (u) { locationObj.href = u; const idx = u.indexOf('#'); locationObj.hash = idx >= 0 ? u.slice(idx) : ''; } },
    replaceState(_s, _t, u) { if (u) { locationObj.href = u; const idx = u.indexOf('#'); locationObj.hash = idx >= 0 ? u.slice(idx) : ''; } }
  };

  function ResizeObserver() { this.observe = () => {}; this.disconnect = () => {}; }
  function MutationObserver() { this.observe = () => {}; this.disconnect = () => {}; }
  function IntersectionObserver() { this.observe = () => {}; this.disconnect = () => {}; }
  function DOMParser() {}
  DOMParser.prototype.parseFromString = function (html) {
    let m = /<script[^>]*\bid=["']reportData["'][^>]*>([\s\S]*?)<\/script>/i.exec(String(html || ''));
    if (!m) m = /<script[^>]*type=["']application\/json["'][^>]*>([\s\S]*?)<\/script>/i.exec(String(html || ''));
    const txt = m ? m[1] : '';
    return {
      getElementById: id => (id === 'reportData' && txt ? { textContent: txt } : null),
      querySelector: () => (txt ? { textContent: txt } : null)
    };
  };

  const windowObj = {
    matchMedia: () => ({ matches: false, addEventListener() {} }),
    addEventListener() {},
    dispatchEvent() {},
    getSelection: () => ({ toString: () => '' }),
    getComputedStyle: () => ({ display: 'block' }),
    print() { windowObj.__printCalls += 1; },
    __printCalls: 0,
    scrollY: 0,
    scrollTo() {},
    localStorage,
    ResizeObserver,
    location: locationObj,
    history: historyObj
  };

  const sandbox = {
    console,
    Option,
    document: documentObj,
    window: windowObj,
    localStorage,
    location: locationObj,
    history: historyObj,
    ResizeObserver,
    MutationObserver,
    IntersectionObserver,
    DOMParser,
    navigator: { clipboard: null },
    getComputedStyle: windowObj.getComputedStyle,
    requestAnimationFrame: () => 1,
    cancelAnimationFrame: () => {},
    requestIdleCallback: () => 1,
    cancelIdleCallback: () => {},
    setTimeout: () => 1,
    clearTimeout: () => {},
    URL,
    Blob
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(APP_SCRIPT_NO_INIT, ctx, { filename: 'IntuneLens.html#app' });
  return {
    ctx,
    eval: (code) => vm.runInContext(code, ctx)
  };
}

function makeBaseDevice(overrides = {}) {
  return {
    Device: {
      Scope: 'device',
      DeviceName: 'WIN-PC01',
      SerialNumber: 'SN-001',
      IntuneDeviceId: '00000000-0000-0000-0000-000000000051',
      EntraDeviceId: '00000000-0000-0000-0000-000000000061',
      PrimaryUser: 'alex.rivera@contoso.com',
      OS: 'Windows 10.0.22631.4317',
      Compliance: 'Compliant',
      ...(overrides.Device || {})
    },
    Policies: overrides.Policies || [
      {
        PolicyId: '11111111-1111-1111-1111-111111111111',
        Name: 'Contoso BitLocker Baseline',
        Family: 'catalog',
        FamilyLabel: 'Endpoint Security - Disk Encryption',
        Area: 'diskencryption',
        Platform: 'windows',
        Status: 'Applies',
        Reported: 'Succeeded · output: error ignored in script output',
        Via: 'Include: Pilot'
      },
      {
        PolicyId: '22222222-2222-2222-2222-222222222222',
        Name: 'Contoso Legacy BitLocker',
        Family: 'legacy',
        FamilyLabel: 'Template - Endpoint protection',
        Area: 'diskencryption',
        Platform: 'windows',
        Status: 'Applies',
        Reported: 'Error (5)',
        Via: 'Include: All devices'
      },
      {
        PolicyId: '33333333-3333-3333-3333-333333333333',
        Name: 'Contoso Wallpaper',
        Family: 'catalog',
        FamilyLabel: 'Settings Catalog',
        Area: 'configuration',
        Platform: 'macos',
        Status: 'Applies',
        Reported: 'Succeeded',
        Via: 'Include: All devices'
      }
    ],
    Settings: overrides.Settings || [
      {
        PolicyId: '11111111-1111-1111-1111-111111111111',
        PolicyName: 'Contoso BitLocker Baseline',
        FamilyLabel: 'Endpoint Security - Disk Encryption',
        Category: 'BitLocker',
        Key: 'bl_req',
        Setting: 'Require Device Encryption',
        Value: '1',
        Conflict: 'CONFLICT',
        ConflictKeys: ['x:csp:bl_req']
      },
      {
        PolicyId: '22222222-2222-2222-2222-222222222222',
        PolicyName: 'Contoso Legacy BitLocker',
        FamilyLabel: 'Template - Endpoint protection',
        Category: 'BitLocker',
        Key: 'bl_req_legacy',
        Setting: 'Require Device Encryption',
        Value: '0',
        Conflict: 'CONFLICT',
        ConflictKeys: ['x:csp:bl_req']
      },
      {
        PolicyId: '33333333-3333-3333-3333-333333333333',
        PolicyName: 'Contoso Wallpaper',
        FamilyLabel: 'Settings Catalog',
        Category: 'Personalization',
        Key: 'accent_color',
        Setting: 'Accent Color',
        Value: '#0078d4',
        Conflict: ''
      }
    ],
    Shadow: overrides.Shadow || [],
    Conflicts: overrides.Conflicts || [
      {
        Key: 'x:csp:bl_req',
        Kind: 'conflict',
        Setting: 'Require Device Encryption',
        Sources: [
          { PolicyId: '11111111-1111-1111-1111-111111111111', Policy: 'Contoso BitLocker Baseline', Value: '1' },
          { PolicyId: '22222222-2222-2222-2222-222222222222', Policy: 'Contoso Legacy BitLocker', Value: '0' }
        ]
      },
      {
        Key: 'app:44444444-4444-4444-4444-444444444444',
        Kind: 'app',
        Setting: 'Contoso Agent',
        Sources: [
          { PolicyId: 'app:44444444-4444-4444-4444-444444444444', Policy: 'Contoso Agent', Value: 'Required vs Uninstall' }
        ]
      }
    ],
    Apps: overrides.Apps || [
      {
        AppId: '44444444-4444-4444-4444-444444444444',
        Name: 'Contoso Agent',
        Type: 'Win32 app',
        Platform: 'windows',
        Status: 'Applies',
        EffectiveIntent: 'required',
        IntentConflict: false,
        Reported: { Intent: 'Required', InstallState: 'Installed', Version: '1.0', Mismatch: false }
      },
      {
        AppId: '55555555-5555-5555-5555-555555555555',
        Name: 'Contoso Healthy App',
        Type: 'Win32 app',
        Platform: 'macos',
        Status: 'Applies',
        EffectiveIntent: 'available',
        IntentConflict: false,
        Reported: { Intent: 'Available', InstallState: 'Installed', Version: '2.0', Mismatch: false }
      }
    ],
    ConditionalAccess: overrides.ConditionalAccess || [],
    DefaultCompliance: overrides.DefaultCompliance || null
  };
}

const results = [];
async function test(name, fn) {
  const start = Date.now();
  try {
    await fn();
    const ms = Date.now() - start;
    results.push({ name, passed: true, ms, error: '' });
    console.log(`  [PASS] ${name} (${ms}ms)`);
  } catch (err) {
    const ms = Date.now() - start;
    const msg = err && err.message ? err.message : String(err);
    results.push({ name, passed: false, ms, error: msg });
    console.error(`  [FAIL] ${name} (${ms}ms)\n         -> ${msg}`);
  }
}

console.log('\n[IntuneLens.html Headless Node.js Suite]');

await test('Template security invariants: node --check syntax, strict CSP, Schema v9, zero inline on*=/style=', () => {
  assert.ok(EXEC_SCRIPTS.length >= 1, 'Expected executable <script> blocks in IntuneLens.html');
  for (let i = 0; i < EXEC_SCRIPTS.length; i++) {
    new vm.Script(EXEC_SCRIPTS[i], { filename: `IntuneLens.html#script-${i + 1}` });
    const tmp = path.join(fs.mkdtempSync(path.join(osTmpDir(), 'il-jschk-')), `s${i}.js`);
    try {
      fs.writeFileSync(tmp, EXEC_SCRIPTS[i], 'utf8');
      execFileSync(process.execPath, ['--check', tmp], { stdio: 'pipe' });
    } finally {
      fs.rmSync(path.dirname(tmp), { recursive: true, force: true });
    }
  }
  assert.ok(HTML_SOURCE.includes('<meta name="intunelens-schema" content="9">'), 'Missing Schema v9 meta tag');
  assert.ok(HTML_SOURCE.includes('<script id="reportData" type="application/json">__DATA__</script>'), 'Missing JSON data island');

  const cspMatch = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i.exec(HTML_SOURCE);
  assert.ok(cspMatch, 'Missing Content-Security-Policy meta tag');
  for (const dir of ["default-src 'none'", "connect-src 'none'", "object-src 'none'", "base-uri 'none'", "form-action 'none'"]) {
    assert.ok(cspMatch[1].includes(dir), `CSP missing directive: ${dir}`);
  }

  const markupOnly = HTML_SOURCE
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '');
  assert.equal((markupOnly.match(/<[^!>][^>]*\son[a-z]+\s*=\s*["']/gi) || []).length, 0, 'Found inline on*= attribute in HTML markup');
  assert.equal((markupOnly.match(/<[^!>][^>]*\sstyle\s*=\s*["']/gi) || []).length, 0, 'Found inline style= attribute in HTML markup');
  assert.equal((EXEC_SCRIPTS.join('\n').match(/\bstyle\s*=\s*["']/gi) || []).length, 0, 'Found inline style= in JS templates');
});

await test('normalizePayload() & loadSnapshotBatch(): Schema v7, v8, v9, raw single-device JSON, and strict corruption rejection', async () => {
  // 1) Schema v7 snapshot (SettingRows, legacy conflict kinds, nested Device.ConditionalAccess/DefaultCompliance, string warnings)
  const v7 = {
    schema: 7,
    tenantName: 'LegacyCo',
    warnings: ['Legacy warning text'],
    devices: [{
      Device: {
        DeviceName: 'V7-PC',
        Scope: 'device',
        ConditionalAccess: [{ Id: 'ca-1', Name: 'Legacy CA', State: 'Enabled', Outcome: 'Satisfied' }],
        DefaultCompliance: { SecureByDefault: true, CheckinThresholdDays: 30 }
      },
      Policies: [{ PolicyId: 'p1', Name: 'Legacy Pol', Family: 'legacy', Status: 'Applies' }],
      SettingRows: [{ PolicyId: 'p1', Key: 'k1', Setting: 'Legacy Setting', Value: '1', Conflict: 'DefenderMerge' }],
      Conflicts: [
        { Key: 'k1', Kind: 'defenderMerge', Setting: 'Legacy Setting', Sources: [] },
        { Key: 'k2', Kind: 'complianceUnion', Setting: 'Min Len', Sources: [] }
      ]
    }]
  };
  const sb7 = createViewerSandbox(v7);
  const res7 = sb7.eval('({ err: DATA_ERROR, schema: DATA.schema, sets: DATA.devices[0].Settings, confs: DATA.devices[0].Conflicts, ca: DATA.devices[0].ConditionalAccess, defComp: DATA.devices[0].DefaultCompliance, warns: DATA.warnings, portal: DATA.portalBase })');
  assert.equal(res7.err, '');
  assert.equal(res7.schema, 7);
  assert.equal(res7.sets.length, 1);
  assert.equal(res7.sets[0].Conflict, 'AdditiveMerge');
  assert.equal(res7.confs[0].Kind, 'additive-merge');
  assert.equal(res7.confs[1].Kind, 'compliance-union');
  assert.equal(res7.ca.length, 1);
  assert.equal(res7.defComp.SecureByDefault, true);
  assert.equal(res7.warns[0].Message, 'Legacy warning text');
  assert.equal(res7.portal, 'https://intune.microsoft.com');

  // 2) Schema v8 compressed settingDefs + USGov environment (ignoring arbitrary portalBase)
  const v8 = {
    schema: 8,
    environment: 'USGov',
    portalBase: 'https://evil.invalid',
    settingDefs: [['k_enc', 'Require Encryption', 'BitLocker', 'Info text', 'https://learn.microsoft.com/test']],
    devices: [{
      Device: { DeviceName: 'V8-GOV', Scope: 'device' },
      Policies: [{ PolicyId: 'p8', Name: 'Gov Policy', Family: 'catalog', FamilyLabel: 'Settings Catalog', Via: 'All devices' }],
      Settings: [[0, 0, 'Enabled', { Conflict: 'conflict' }]]
    }]
  };
  const sb8 = createViewerSandbox(v8);
  const res8 = sb8.eval('({ err: DATA_ERROR, portal: DATA.portalBase, hasDefs: "settingDefs" in DATA, row: DATA.devices[0].Settings[0] })');
  assert.equal(res8.err, '');
  assert.equal(res8.portal, 'https://intune.microsoft.us');
  assert.equal(res8.hasDefs, false);
  assert.equal(res8.row.Key, 'k_enc');
  assert.equal(res8.row.PolicyId, 'p8');
  assert.equal(res8.row.Conflict, 'CONFLICT');

  // 3) Strict corruption rejection in normalizePayload
  const sbErr = createViewerSandbox({ schema: 9, devices: [] });
  for (const bad of [
    null,
    [],
    {},
    { schema: 9, devices: [{}] },
    { schema: 9, settingDefs: [], devices: [{ Device: { DeviceName: 'Bad' }, Policies: [{ PolicyId: 'p1' }], Settings: [[0, 0, 'LEAK']] }] },
    { schema: 9, settingDefs: [['k', 's']], devices: [{ Device: { DeviceName: 'Bad' }, Policies: [], Settings: [[0, 0, 'LEAK']] }] },
    { schema: 9, warnings: [], sourceReports: [{ scopeIndexes: [0], warningIndexes: [5] }], devices: [{ Device: { DeviceName: 'Bad' } }] }
  ]) {
    sbErr.ctx.__bad = bad;
    assert.throws(() => sbErr.eval('normalizePayload(__bad)'), 'Expected normalizePayload to reject malformed payload');
  }

  // 4) Raw single-device JSON imported through loadSnapshotBatch
  const sbBatch = createViewerSandbox({ schema: 9, devices: [] });
  sbBatch.ctx.__files = [
    { name: 'raw-device.json', async text() { return JSON.stringify(makeBaseDevice({ Device: { DeviceName: 'RAW-PC' } })); } },
    { name: 'corrupt.json', async text() { return JSON.stringify({ schema: 9, devices: [{ Device: { DeviceName: 'CORRUPT' }, Policies: [], Settings: [[0, 0, 'X']] }] }); } }
  ];
  await sbBatch.eval('loadSnapshotBatch(__files)');
  const batchRes = sbBatch.eval('({ count: DATA.devices.length, name: DATA.devices[0]?.Device?.DeviceName, issuesText: document.getElementById("importIssues")?.textContent || "" })');
  assert.equal(batchRes.count, 1, 'Raw single-device JSON should load while corrupt file is skipped');
  assert.equal(batchRes.name, 'RAW-PC');
});

await test('sourceReports per-scope metadata forwarding (simulation, query, mode, scope, driftSummary) & multi-cloud defaultPortalBase', () => {
  const combined = {
    schema: 9,
    environment: 'Global',
    query: 'Combined Compare',
    warnings: ['Global warn', 'USGov warn', 'China warn'],
    sourceReports: [
      {
        tenantName: 'GlobalCo', environment: 'Global', scopeIndexes: [0], warningIndexes: [0],
        query: 'Device: WIN-GLOBAL', mode: 'name', scope: 'device', fastMode: false,
        simulation: { active: true, target: 'Device', addGroups: [{ id: 'g1', name: 'Pilot' }], removeGroups: [] },
        driftSummary: { driftedDevices: 1, totalDevices: 1, totalChanges: 2 }
      },
      {
        tenantName: 'GovCo', environment: 'USGov', scopeIndexes: [1], warningIndexes: [1],
        query: 'Device: WIN-GOV', mode: 'serial', scope: 'device', fastMode: true
      },
      {
        tenantName: 'DoDCo', environment: 'USGovDoD', scopeIndexes: [2], warningIndexes: [],
        query: 'Device: WIN-DOD', mode: 'id', scope: 'device', fastMode: false
      },
      {
        tenantName: 'ChinaCo', environment: 'China', scopeIndexes: [3], warningIndexes: [2],
        query: 'ContosoCN', mode: 'all', scope: 'tenant', fastMode: false
      }
    ],
    devices: [
      makeBaseDevice({ Device: { DeviceName: 'WIN-GLOBAL' } }),
      makeBaseDevice({ Device: { DeviceName: 'WIN-GOV' } }),
      makeBaseDevice({ Device: { DeviceName: 'WIN-DOD' } }),
      makeBaseDevice({ Device: { DeviceName: 'ChinaCo', Scope: 'tenant' } })
    ]
  };
  const sb = createViewerSandbox(combined);
  const meta = sb.eval(`({
    m0: reportFor(DATA.devices[0]),
    m1: reportFor(DATA.devices[1]),
    m2: reportFor(DATA.devices[2]),
    m3: reportFor(DATA.devices[3])
  })`);
  assert.equal(meta.m0.portalBase, 'https://intune.microsoft.com');
  assert.equal(meta.m1.portalBase, 'https://intune.microsoft.us');
  assert.equal(meta.m2.portalBase, 'https://intune.microsoft.us');
  assert.equal(meta.m3.portalBase, 'https://endpoint.microsoft.cn');
  assert.equal(meta.m1.fastMode, true);
  assert.equal(meta.m0.warnings.length, 1);
  // Track B assertions: per-scope simulation, query, mode, scope, driftSummary preserved on meta
  assert.equal(meta.m0.simulation?.active, true, 'sourceReports meta should preserve per-scope simulation');
  assert.equal(meta.m0.query, 'Device: WIN-GLOBAL', 'sourceReports meta should preserve per-scope query');
  assert.equal(meta.m1.mode, 'serial', 'sourceReports meta should preserve per-scope mode');
  assert.equal(meta.m3.scope, 'tenant', 'sourceReports meta should preserve per-scope scope');
  assert.equal(meta.m0.driftSummary?.driftedDevices, 1, 'sourceReports meta should preserve per-scope driftSummary');
});

await test('intunePortalUrl(): multi-cloud links & Family==="extra" subtype routing (PowerShell vs Update/macOS/Linux)', () => {
  const payload = {
    schema: 9,
    environment: 'USGov',
    devices: [makeBaseDevice()]
  };
  const sb = createViewerSandbox(payload);
  const guid = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
  const urls = sb.eval(`({
    catalog: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "catalog", FamilyLabel: "Settings Catalog" }),
    psScript: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Platform Script (PowerShell)" }),
    winFeature: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Windows Update - Feature" }),
    winQuality: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Windows Update - Quality (expedite)" }),
    winHotpatch: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Windows Update - Quality update policy (hotpatch)" }),
    winDrivers: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Windows Update - Drivers" }),
    macShell: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Platform Script (macOS shell)" }),
    linuxShell: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Platform Script (Linux shell)" }),
    macAttr: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Custom Attribute (macOS)" }),
    linuxComp: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "extra", FamilyLabel: "Custom Compliance Script (Linux)" }),
    reportedOnly: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "catalog", Status: "ReportedOnly" })
  })`);

  assert.ok(urls.catalog.startsWith('https://intune.microsoft.us/'), 'USGov cloud portalBase expected');
  assert.ok(urls.psScript.includes('ConfigureScriptMenuBlade/~/overview/scriptId/' + guid), 'PowerShell script must route to ConfigureScriptMenuBlade');
  assert.equal(urls.reportedOnly, '', 'ReportedOnly policy must not emit a portal link');

  // Track B assertions: non-PowerShell Family==="extra" subtypes must NOT route to broken PowerShell ConfigureScriptMenuBlade
  for (const [label, url] of Object.entries({
    winFeature: urls.winFeature,
    winQuality: urls.winQuality,
    winHotpatch: urls.winHotpatch,
    winDrivers: urls.winDrivers,
    macShell: urls.macShell,
    linuxShell: urls.linuxShell,
    macAttr: urls.macAttr,
    linuxComp: urls.linuxComp
  })) {
    assert.ok(!url.includes('ConfigureScriptMenuBlade'), `${label} must not route to Windows PowerShell ConfigureScriptMenuBlade (got: ${url})`);
    if (url) {
      assert.ok(url.startsWith('https://intune.microsoft.us/'), `${label} URL must respect USGov portalBase (got: ${url})`);
    }
  }
});

await test('computeDiffData() & computeFleetMatrix(): pairwise diff and multi-scope baseline matrix', () => {
  const d0 = makeBaseDevice({ Device: { DeviceName: 'PC-BASE' } });
  const d1 = makeBaseDevice({ Device: { DeviceName: 'PC-DRIFT' } });
  d1.Settings[0].Value = '0';
  d1.Policies.push({ PolicyId: '99999999-9999-9999-9999-999999999999', Name: 'Extra Policy', Family: 'catalog', Status: 'Applies' });
  const d2 = makeBaseDevice({ Device: { DeviceName: 'PC-MATCH' } });

  const sb = createViewerSandbox({
    schema: 9,
    driftSummary: { baselineIndex: 0, baselineDevice: 'PC-BASE', driftedDevices: 1, totalDevices: 2, totalChanges: 2 },
    devices: [d0, d1, d2]
  });
  const out = sb.eval(`
    rebuildIndex();
    cmpIdxA = 0; cmpIdxB = 1;
    const diff = computeDiffData();
    const matrix = computeFleetMatrix();
    ({
      polAdded: diff.policies.filter(r => r.change === "added").length,
      setChanged: diff.settings.filter(r => r.change === "changed").length,
      matrixDevices: matrix.devDrift.length,
      baselineFlags: matrix.devDrift.map(x => x.isBaseline),
      driftTotals: matrix.devDrift.map(x => x.total),
      settingRows: matrix.settings.length
    })
  `);
  assert.equal(out.polAdded, 1, 'Pairwise diff should detect 1 added policy');
  assert.ok(out.setChanged >= 1, 'Pairwise diff should detect changed BitLocker setting');
  assert.equal(out.matrixDevices, 3);
  assert.deepEqual(Array.from(out.baselineFlags), [true, false, false]);
  assert.equal(out.driftTotals[0], 0, 'Baseline device has 0 drift against itself');
  assert.ok(out.driftTotals[1] > 0, 'Drifted device must show non-zero fleet matrix drift');
  assert.equal(out.driftTotals[2], 0, 'Matching device must have 0 fleet matrix drift');
  assert.ok(out.settingRows >= 3);
});

await test('buildAiMarkdown() & aiFilteredScope(): modes, output omission, SettingStatus Detail redaction, filtered Conflicts retention & app:<id> troubleshooting', () => {
  const d0 = makeBaseDevice();
  d0.Policies.push({
    PolicyId: '66666666-6666-6666-6666-666666666666',
    Name: 'Contoso Secret OMA',
    Family: 'legacy',
    FamilyLabel: 'Template - Custom OMA-URI',
    Area: 'configuration',
    Platform: 'windows',
    Status: 'Applies',
    Reported: 'Error',
    SettingStatus: [
      { Setting: 'Custom OMA-URI: Escrow', Status: 'Error', Detail: 'LEAK_HTML_OMA_RAW' },
      { Setting: 'Custom OMA-URI: Multi', Status: 'Error', Detail: 'currentValue: LEAK_HTML_CAMEL\nLEAK_HTML_LINE2' }
    ]
  });
  d0.Policies[1].SettingStatus = [
    { Setting: 'Require Device Encryption', Status: 'Error', Detail: 'current value: LEAK_HTML_CURVAL' }
  ];
  const d1 = makeBaseDevice({ Device: { DeviceName: 'WIN-PC02', SerialNumber: 'SN-002' } });
  d1.Settings[0].Value = '0';

  const sb = createViewerSandbox({ schema: 9, tenantName: 'Contoso', devices: [d0, d1] });
  const out = sb.eval(`
    rebuildIndex();
    const full = buildAiMarkdown([DATA.devices[0]], "Full", true, 32000, "")[0];
    const sec = buildAiMarkdown([DATA.devices[0]], "Security", false, 32000, "")[0];
    const trb = buildAiMarkdown([DATA.devices[0]], "Troubleshooting", false, 32000, "")[0];
    const chg = buildAiMarkdown([DATA.devices[0], DATA.devices[1]], "Changes", false, 32000, "")[0];
    byId("q").value = "BitLocker";
    const filtSettings = aiFilteredScope("settings");
    const filtPolicies = aiFilteredScope("policies");
    ({
      full, sec, trb, chg,
      filtSetCount: filtSettings.Settings.length,
      filtSetConfCount: filtSettings.Conflicts.length,
      filtPolCount: filtPolicies.Policies.length,
      filtPolConfCount: filtPolicies.Conflicts.length
    })
  `);

  assert.ok(!out.full.includes('error ignored in script output'), 'Script output after · output: must be omitted from Markdown');
  assert.ok(!out.full.includes('Contoso'), 'Masked Markdown must hide tenantName');
  assert.ok(out.sec.includes('Require Device Encryption'), 'Security mode must keep BitLocker setting');
  assert.ok(!out.sec.includes('Accent Color'), 'Security mode should exclude non-security Accent Color');
  assert.ok(out.chg.includes('Before') && out.chg.includes('After'), 'Changes mode must emit Before/After delta');

  // Track B assertions:
  assert.ok(!out.full.includes('LEAK_HTML_OMA_RAW'), 'buildAiMarkdown() must withhold non-prefix SettingStatus[].Detail on OMA-URI policies');
  assert.ok(!out.full.includes('LEAK_HTML_CAMEL') && !out.full.includes('LEAK_HTML_LINE2'), 'buildAiMarkdown() must redact multiline currentValue: in SettingStatus[].Detail');
  assert.ok(!out.full.includes('LEAK_HTML_CURVAL'), 'buildAiMarkdown() must redact current value: in SettingStatus[].Detail');
  assert.ok(out.trb.includes('Contoso Agent'), 'Troubleshooting Markdown must include app referenced by app:<id> conflict');
  assert.ok(out.filtSetCount >= 1);
  assert.ok(out.filtSetConfCount >= 1, 'aiFilteredScope("settings") must preserve matching Conflicts for filtered settings');
  assert.ok(out.filtPolCount >= 1);
  assert.ok(out.filtPolConfCount >= 1, 'aiFilteredScope("policies") must preserve matching Conflicts for filtered policies');
});

await test('safeRichValueHtml(): preserves rich formatting under field-scoped/negated queries, falls back on value match', () => {
  const sb = createViewerSandbox({ schema: 9, devices: [makeBaseDevice()] });
  const out = sb.eval(`
    const swatchHex = "#0078d4";
    const asrGuid = "d4f940ab-401b-4efc-aadc-ad5f3c50688a";
    const fallbackNoMark = "<span>#0078d4</span>";
    const fallbackAsrNoMark = "<span>" + asrGuid + "</span>";
    const fallbackWithMark = "<span>#<mark>0078d4</mark></span>";
    ({
      scopedHex: safeRichValueHtml(swatchHex, { groups: parseQuery("policy:bitlocker"), field: "value" }, fallbackNoMark),
      negatedAsr: safeRichValueHtml(asrGuid, { groups: parseQuery("-admx"), field: "value" }, fallbackAsrNoMark),
      valueMatch: safeRichValueHtml(swatchHex, { groups: parseQuery("0078d4"), field: "value" }, fallbackWithMark)
    })
  `);
  // Track B assertions: field-scoped and negated queries must NOT strip rich rendering
  assert.ok(out.scopedHex !== '<span>#0078d4</span>' && /svg|swatch/i.test(out.scopedHex),
    `Expected rich color swatch under policy:bitlocker, got: ${out.scopedHex}`);
  assert.ok(out.negatedAsr !== '<span>d4f940ab-401b-4efc-aadc-ad5f3c50688a</span>' && /office|child process|asr/i.test(out.negatedAsr),
    `Expected rich ASR GUID resolution under -admx, got: ${out.negatedAsr}`);
  // Value-matching query with <mark> in fallback should keep highlight visible
  assert.ok(/<mark>/i.test(out.valueMatch), 'Expected <mark> highlight to survive when value term matches');
});

await test('reportedIssue() & reportedStatusText(): PS1 parity (failover not an error; · value: verbatim)', () => {
  const sb = createViewerSandbox({ schema: 9, devices: [makeBaseDevice()] });
  const out = sb.eval(`({
    failover: reportedIssue("Failover cluster ready"),
    zeroErr: reportedIssue("0 errors"),
    noErr: reportedIssue("No errors"),
    outputErr: reportedIssue("Succeeded · output: error details"),
    realErr: reportedIssue("Error (5)"),
    failedZero: reportedIssue("Failed · 0 errors"),
    nonComp: reportedIssue("Non-compliant"),
    notComp: reportedIssue("NotCompliant"),
    conflict: reportedIssue("Conflict"),
    scriptErr: reportedIssue("scriptError"),
    uninstFail: reportedIssue("uninstallFailed"),
    statusRem: reportedStatusText("No issues (withoutRemediation)"),
    statusOut: reportedStatusText("Succeeded · output: lastBootTime ok"),
    statusVal: reportedStatusText("Succeeded · value: customCamelAttrValue")
  })`);

  assert.equal(out.zeroErr, false);
  assert.equal(out.noErr, false);
  assert.equal(out.outputErr, false);
  assert.equal(out.realErr, true);
  assert.equal(out.failedZero, true);
  assert.equal(out.nonComp, true);
  assert.equal(out.notComp, true);
  assert.equal(out.conflict, true);
  assert.equal(out.scriptErr, true);
  assert.equal(out.uninstFail, true);
  assert.equal(out.statusRem, 'No issues (without remediation)');
  assert.equal(out.statusOut, 'Succeeded · output: lastBootTime ok');
  // Track B parity assertions:
  assert.equal(out.failover, false, 'Substring "failover" must NOT trigger reportedIssue()');
  assert.equal(out.statusVal, 'Succeeded · value: customCamelAttrValue', 'Text after · value: must not split camelCase');
});

await test('Hard vs app-intent conflict separation, platform-aware triage, URL hash state & parseQuery/qMatch', () => {
  const sb = createViewerSandbox({ schema: 9, devices: [makeBaseDevice()] });
  const out = sb.eval(`
    rebuildIndex();
    const hardMatchApp = matchesConflictKind({ Kind: "app" }, "conflict");
    const appMatchApp = matchesConflictKind({ Kind: "app" }, "app");
    const hardCountAll = triagePresetCount("conflicts");
    FS.plat.add("macos");
    const hardCountMac = triagePresetCount("conflicts");
    FS.plat.clear();

    // URL hash round-trip for activeHygieneFilter & ckind="app"
    activeHygieneFilter = "deleted-groups";
    confKindFilter = "app";
    const hashUrl = buildHashUrl();
    const hashPayload = JSON.parse(decodeURIComponent(hashUrl.split("#")[1] || "{}"));

    activeHygieneFilter = "";
    confKindFilter = "all";
    applyStateObj(hashPayload);
    const restoredHygiene = activeHygieneFilter;
    const restoredCkind = confKindFilter;

    // Back/Forward to state without activeHygieneFilter must clear it
    applyStateObj({ t: "policies" });
    const clearedHygiene = activeHygieneFilter;

    // Query parser & matching (via fieldsOf + parseQuery + qMatch)
    const fBase = fieldsOf("setting", DATA.devices[0].Settings[0]);
    const fLegacy = fieldsOf("setting", DATA.devices[0].Settings[1]);
    const fWall = fieldsOf("setting", DATA.devices[0].Settings[2]);
    const q1 = parseQuery('policy:bitlocker -legacy "Require Device"');
    const hit1 = qMatch(q1, fBase);
    const missNeg = qMatch(q1, fLegacy);
    const qOr = parseQuery('bitlocker|wallpaper');
    const hitOr = qMatch(qOr, fWall);

    ({
      hardMatchApp, appMatchApp, hardCountAll, hardCountMac,
      restoredHygiene, restoredCkind, clearedHygiene,
      hit1, missNeg, hitOr
    })
  `);

  assert.equal(out.appMatchApp, true);
  assert.equal(out.hit1, true);
  assert.equal(out.missNeg, false);
  assert.equal(out.hitOr, true);

  // Track B assertions:
  assert.equal(out.hardMatchApp, false, 'Kind==="app" must NOT match hard "conflict" filter');
  assert.equal(out.hardCountAll, 1, 'Hard conflicts count must exclude Kind==="app"');
  assert.equal(out.hardCountMac, 0, 'triagePresetCount("conflicts") must respect active FS.plat filter');
  assert.equal(out.restoredHygiene, 'deleted-groups', 'buildHashUrl/applyStateObj must round-trip activeHygieneFilter');
  assert.equal(out.restoredCkind, 'app', 'applyStateObj must allow ckind="app"');
  assert.equal(out.clearedHygiene, '', 'applyStateObj must clear activeHygieneFilter when absent');
});

function osTmpDir() {
  return process.env.TMPDIR || process.env.TEMP || process.env.TMP || '/tmp';
}

const passed = results.filter(r => r.passed).length;
const failed = results.filter(r => !r.passed).length;
const totalMs = results.reduce((acc, r) => acc + r.ms, 0);
console.log(`\nHtmlViewer.Tests.mjs completed in ${totalMs}ms -- Passed: ${passed}, Failed: ${failed}, Total: ${results.length}`);
if (failed > 0) process.exit(1);
