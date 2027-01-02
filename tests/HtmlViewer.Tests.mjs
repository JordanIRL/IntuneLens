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
    dispatchEvent(ev) {
      const type = typeof ev === 'string' ? ev : ev?.type;
      const evt = typeof ev === 'string' ? { type, target: this, preventDefault() {}, stopPropagation() {} } : { target: this, preventDefault() {}, stopPropagation() {}, ...ev };
      for (const fn of (this._listeners[type] || [])) fn(evt);
      return true;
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

await test('AI Export dialog: smart Scope defaults, tab labels, live summary, counts & masking toggle', () => {
  const d0 = makeBaseDevice({
    DefaultCompliance: { SecureByDefault: true, CheckinThresholdDays: 30, EnhancedJailbreakDetection: false },
    ConditionalAccess: [
      { Id: 'ca-1', Name: 'Require MFA', State: 'enabled', GrantControls: 'mfa', Outcome: 'Satisfied', Reason: 'MFA met' },
      { Id: 'ca-2', Name: 'Block legacy auth', State: 'enabled', GrantControls: 'block', Outcome: 'Blocked', Reason: 'Legacy client' }
    ],
    Shadow: [
      {
        PolicyId: '11111111-1111-1111-1111-111111111111',
        PolicyName: 'Contoso BitLocker Baseline',
        FamilyLabel: 'Endpoint Security - Disk Encryption',
        Category: 'BitLocker',
        Key: 'bl_shadow',
        Setting: 'Shadow Setting',
        Value: '1'
      }
    ]
  });
  d0.Policies.push({
    PolicyId: '66666666-6666-6666-6666-666666666666',
    Name: 'Contoso Secret OMA',
    Family: 'legacy',
    FamilyLabel: 'Template - Custom OMA-URI',
    Area: 'configuration',
    Platform: 'windows',
    Status: 'Applies',
    Reported: 'Succeeded',
    SettingStatus: [
      { Setting: 'Custom OMA-URI: Token', Status: 'Error', Detail: 'SECRET_OMA_DETAIL' }
    ]
  });
  d0.Settings.push({
    PolicyId: '66666666-6666-6666-6666-666666666666',
    PolicyName: 'Contoso Secret OMA',
    FamilyLabel: 'Template - Custom OMA-URI',
    Category: 'Custom',
    Key: 'oma:secret-token',
    Setting: 'Custom OMA-URI: Token',
    Value: 'RAW_SECRET_VALUE',
    IsSecret: true
  });
  d0.Policies.push({
    PolicyId: '77777777-7777-7777-7777-777777777777',
    Name: 'Edge App Config',
    Family: 'appconfig',
    FamilyLabel: 'App configuration policy',
    Area: 'apps',
    Platform: 'windows',
    Status: 'Applies',
    Reported: 'Succeeded'
  });

  const d1 = makeBaseDevice({
    Device: { DeviceName: 'WIN-PC02', SerialNumber: 'SN-002' },
    DefaultCompliance: { SecureByDefault: true, CheckinThresholdDays: 30, EnhancedJailbreakDetection: false },
    ConditionalAccess: [
      { Id: 'ca-1', Name: 'Require MFA', State: 'enabled', GrantControls: 'mfa', Outcome: 'Satisfied', Reason: 'MFA met' }
    ]
  });
  d1.Settings[0].Value = '0';
  d1.Conflicts[0].Sources[0].Value = '0';
  d1.Policies.push({
    PolicyId: '66666666-6666-6666-6666-666666666666',
    Name: 'Contoso Secret OMA',
    Family: 'legacy',
    FamilyLabel: 'Template - Custom OMA-URI',
    Area: 'configuration',
    Platform: 'windows',
    Status: 'Applies',
    Reported: 'Succeeded'
  });
  d1.Settings.push({
    PolicyId: '66666666-6666-6666-6666-666666666666',
    PolicyName: 'Contoso Secret OMA',
    FamilyLabel: 'Template - Custom OMA-URI',
    Category: 'Custom',
    Key: 'oma:secret-token',
    Setting: 'Custom OMA-URI: Token',
    Value: 'RAW_SECRET_VALUE_2',
    IsSecret: true
  });
  d1.Policies.push({
    PolicyId: '88888888-8888-8888-8888-888888888888',
    Name: 'Added Extra Policy',
    Family: 'catalog',
    FamilyLabel: 'Settings Catalog',
    Area: 'configuration',
    Platform: 'windows',
    Status: 'Applies',
    Reported: 'Succeeded'
  });

  const sb = createViewerSandbox({ schema: 9, tenantName: 'Contoso', devices: [d0, d1] });
  const strip = s => String(s || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();

  const res = sb.eval(`
    rebuildIndex();
    bindAiExport();
    const snap = () => ({
      mode: byId("aiMode").value,
      scope: byId("aiScope").value,
      scope0Label: byId("aiScope").options[0].textContent,
      scope0Disabled: byId("aiScope").options[0].disabled,
      scope1Label: byId("aiScope").options[1].textContent,
      scope2Label: byId("aiScope").options[2].textContent,
      scopeHidden: byId("aiScopeLabel").hidden,
      sumWarn: byId("aiSummary").classList.contains("is-warn"),
      sumScopeHidden: byId("aiSummaryScope").hidden,
      sumScopeWarn: byId("aiSummaryScope").classList.contains("is-warn"),
      sumMode: byId("aiSummaryMode").innerHTML,
      sumScope: byId("aiSummaryScope").innerHTML,
      sumCounts: byId("aiSummaryCounts").innerHTML,
      sumMask: byId("aiSummaryMask").innerHTML,
      status: byId("aiStatus").textContent
    });

    // 1. Unfiltered settings tab -> defaults to "current", label shows "Current tab · Settings tab only"
    currentTab = "settings";
    byId("q").value = "";
    byId("aiOpen").click();
    const unfilteredSettings = snap();

    // 2. Filtered settings tab (search query) -> defaults to "filtered", label shows "Filtered · Settings tab only"
    byId("q").value = "BitLocker";
    byId("aiOpen").click();
    const filteredSettings = snap();
    byId("q").value = "";

    // 3. Unfiltered overview tab -> option 0 disabled, defaults to "current"
    currentTab = "overview";
    byId("aiOpen").click();
    const overviewSnap = snap();

    // 4. Filtered policies tab (platform facet) -> defaults to "filtered"
    currentTab = "policies";
    FS.plat.add("windows");
    byId("aiOpen").click();
    const filteredPolicies = snap();
    FS.plat.clear();

    // 5. Filtered apps tab (platform facet) -> defaults to "filtered"
    currentTab = "apps";
    FS.plat.add("windows");
    byId("aiOpen").click();
    const filteredApps = snap();
    FS.plat.clear();

    // 6. Filtered conflicts tab (confKindFilter) -> defaults to "filtered"
    currentTab = "conflicts";
    confKindFilter = "conflict";
    byId("aiOpen").click();
    const filteredConflicts = snap();
    confKindFilter = "all";

    // 7. Filtered appconfigs tab (search query) -> defaults to "filtered"
    currentTab = "appconfigs";
    byId("q").value = "Edge";
    byId("aiOpen").click();
    const filteredAppConfigs = snap();
    byId("q").value = "";

    // 8. Modes on full current scope: Full, Troubleshooting, Security, All scopes, Mask OFF
    currentTab = "settings";
    byId("aiOpen").click();
    const fullCurrent = snap();

    byId("aiMode").value = "Troubleshooting";
    byId("aiMode").dispatchEvent("change");
    const trbCurrent = snap();

    byId("aiMode").value = "Security";
    byId("aiMode").dispatchEvent("change");
    const secCurrent = snap();

    byId("aiMode").value = "Full";
    byId("aiScope").value = "all";
    byId("aiScope").dispatchEvent("change");
    const fullAll = snap();

    byId("aiMask").checked = false;
    byId("aiMask").dispatchEvent("change");
    const maskOff = snap();
    byId("aiMask").checked = true;
    byId("aiMask").dispatchEvent("change");

    // 9. Changes mode: valid pair + equal pair error
    byId("aiMode").value = "Changes";
    byId("aiStart").value = "0";
    byId("aiEnd").value = "1";
    byId("aiMode").dispatchEvent("change");
    const changesPair = snap();

    byId("aiEnd").value = "0";
    byId("aiEnd").dispatchEvent("change");
    const changesEqualErr = snap();

    ({
      unfilteredSettings, filteredSettings, overviewSnap,
      filteredPolicies, filteredApps, filteredConflicts, filteredAppConfigs,
      fullCurrent, trbCurrent, secCurrent, fullAll, maskOff, changesPair, changesEqualErr
    })
  `);

  // Smart default & tab labels
  assert.equal(res.unfilteredSettings.scope, 'current', 'Unfiltered settings tab must default to current scope');
  assert.equal(res.unfilteredSettings.scope0Disabled, false, 'Tab-only option must remain selectable on unfiltered data tab');
  assert.equal(res.unfilteredSettings.scope0Label, 'Current tab · Settings tab only');
  assert.equal(res.unfilteredSettings.sumScopeWarn, false);
  assert.match(strip(res.unfilteredSettings.sumScope), /entire active scope/i);

  assert.equal(res.filteredSettings.scope, 'filtered', 'Filtered settings tab must default to filtered scope');
  assert.equal(res.filteredSettings.scope0Label, 'Filtered · Settings tab only');
  assert.equal(res.filteredSettings.sumScopeWarn, true);
  assert.match(strip(res.filteredSettings.sumScope), /Drops all Apps, Shadow rows, 0-setting policies.*Default Compliance, and Conditional Access/i);
  assert.match(strip(res.filteredSettings.sumCounts), /Shadow 0\/1 \(omitted\)/);
  assert.match(strip(res.filteredSettings.sumCounts), /Apps 0\/2 \(omitted\)/);
  assert.match(strip(res.filteredSettings.sumCounts), /Default compliance omitted/);
  assert.match(strip(res.filteredSettings.sumCounts), /CA 0\/2 \(omitted\)/);

  assert.equal(res.overviewSnap.scope, 'current');
  assert.equal(res.overviewSnap.scope0Disabled, true);

  // Per-tab filtered Scope descriptions
  assert.equal(res.filteredPolicies.scope, 'filtered');
  assert.equal(res.filteredPolicies.scope0Label, 'Filtered · Policies tab only');
  assert.match(strip(res.filteredPolicies.sumScope), /Drops all Apps, app-intent conflicts, Default Compliance, and Conditional Access/i);

  assert.equal(res.filteredApps.scope, 'filtered');
  assert.equal(res.filteredApps.scope0Label, 'Filtered · Apps tab only');
  assert.match(strip(res.filteredApps.sumScope), /Drops all Policies, Settings, Shadow rows, non-app conflicts, Default Compliance, and Conditional Access/i);

  assert.equal(res.filteredConflicts.scope, 'filtered');
  assert.equal(res.filteredConflicts.scope0Label, 'Filtered · Conflicts tab only');
  assert.match(strip(res.filteredConflicts.sumScope), /Drops all Policies, Settings, Shadow rows, Apps, Default Compliance, and Conditional Access/i);

  assert.equal(res.filteredAppConfigs.scope, 'filtered');
  assert.equal(res.filteredAppConfigs.scope0Label, 'Filtered · App configuration tab only');
  assert.match(strip(res.filteredAppConfigs.sumScope), /Drops all other policies, all Apps, Default Compliance, and Conditional Access/i);

  // Full current counts + exact withheld count (1 hidden OMA setting + 1 OMA SettingStatus detail = 2 withheld)
  assert.match(strip(res.fullCurrent.sumMode), /Mode — Full:/);
  assert.match(strip(res.fullCurrent.sumCounts), /Policies 5\/5/);
  assert.match(strip(res.fullCurrent.sumCounts), /Settings 4\/4/);
  assert.match(strip(res.fullCurrent.sumCounts), /Shadow 1\/1/);
  assert.match(strip(res.fullCurrent.sumCounts), /Apps 2\/2/);
  assert.match(strip(res.fullCurrent.sumCounts), /Conflicts 2\/2/);
  assert.match(strip(res.fullCurrent.sumCounts), /Default compliance included/);
  assert.match(strip(res.fullCurrent.sumCounts), /CA 2\/2/);
  assert.match(strip(res.fullCurrent.sumCounts), /2 values withheld/);

  // Troubleshooting counts & description
  assert.match(strip(res.trbCurrent.sumMode), /Mode — Troubleshooting:.*Drops healthy items and always omits Default Compliance/i);
  assert.match(strip(res.trbCurrent.sumCounts), /Policies 3\/5/);
  assert.match(strip(res.trbCurrent.sumCounts), /Apps 1\/2/);
  assert.match(strip(res.trbCurrent.sumCounts), /Default compliance omitted/);
  assert.match(strip(res.trbCurrent.sumCounts), /CA 1\/2/);

  // Security counts & description
  assert.match(strip(res.secCurrent.sumMode), /Mode — Security:.*Apps are matched by name only/i);
  assert.match(strip(res.secCurrent.sumCounts), /Apps 0\/2 \(omitted\)/);
  assert.match(strip(res.secCurrent.sumCounts), /Default compliance included/);
  assert.match(strip(res.secCurrent.sumCounts), /CA 2\/2/);

  // All scopes & Mask ON/OFF
  assert.match(strip(res.fullAll.sumScope), /All scopes \(2\).*deduplicated across scopes/i);
  assert.match(strip(res.fullAll.sumMask), /Masking ON:.*all GUIDs.*Group, policy, and app names remain readable/i);
  assert.match(strip(res.maskOff.sumMask), /Masking OFF:.*Keeps device names, emails, and raw GUIDs visible/i);

  // Changes mode counts & equal-pair error
  assert.equal(res.changesPair.scopeHidden, true);
  assert.equal(res.changesPair.sumScopeHidden, true);
  assert.match(strip(res.changesPair.sumMode), /Mode — Changes:.*Added, Removed, and Changed.*cannot diff withheld values/i);
  assert.match(strip(res.changesPair.sumCounts), /Added 1/);
  assert.match(strip(res.changesPair.sumCounts), /Removed 2/);
  assert.match(strip(res.changesPair.sumCounts), /Changed 3/);
  assert.match(strip(res.changesPair.sumCounts), /unchanged records omitted/);
  assert.match(strip(res.changesPair.sumCounts), /2 withheld values not compared/);
  assert.match(res.changesEqualErr.status, /Cannot export\. Choose two different scopes\./);
  assert.match(strip(res.changesEqualErr.sumCounts), /Choose two different scopes\./);
});

await test('AI Export dialog: multi-part status shows part & total tokens, large record note, and collapsible guide markup', () => {
  const bigPolicies = [];
  const bigSettings = [];
  for (let i = 1; i <= 45; i++) {
    const pid = `10000000-0000-0000-0000-${String(i).padStart(12, '0')}`;
    bigPolicies.push({
      PolicyId: pid,
      Name: `Policy ${i} ` + 'Configuration Baseline '.repeat(4),
      Family: 'catalog',
      FamilyLabel: 'Settings Catalog',
      Area: 'configuration',
      Platform: 'windows',
      Status: 'Applies',
      Reported: 'Succeeded',
      AssignmentDetail: [{ Mode: 'Include', Target: 'Group: All Corporate Workstations', GroupId: 'aaaaaaaa-1111-2222-3333-444444444444' }]
    });
    for (let j = 1; j <= 8; j++) {
      bigSettings.push({
        PolicyId: pid,
        PolicyName: `Policy ${i}`,
        FamilyLabel: 'Settings Catalog',
        Category: 'Security Baseline',
        Key: `k_${i}_${j}`,
        Setting: `Setting ${i}.${j} Long Descriptive Name For Token Split Testing`,
        Value: `ConfiguredValue_${i}_${j}_` + 'x'.repeat(60)
      });
    }
  }
  const d = makeBaseDevice({ Policies: bigPolicies, Settings: bigSettings, Conflicts: [], Apps: [] });
  const sb = createViewerSandbox({ schema: 9, tenantName: 'Contoso', devices: [d] });

  const out = sb.eval(`
    rebuildIndex();
    bindAiExport();
    currentTab = "overview";
    byId("aiLimit").value = "8000";
    byId("aiOpen").click();
    const p1 = {
      partsCount: byId("aiPart").options.length,
      partHidden: byId("aiPartLabel").hidden,
      copyText: byId("aiCopy").textContent,
      dlText: byId("aiDownload").textContent,
      status: byId("aiStatus").textContent
    };
    byId("aiPart").value = "1";
    byId("aiPart").dispatchEvent("change");
    const p2 = {
      status: byId("aiStatus").textContent
    };
    // Force a single oversized record to verify "Kept a large record intact"
    byId("aiLimit").value = "50";
    byId("aiLimit").dispatchEvent("change");
    const largeStatus = byId("aiStatus").textContent;
    ({ p1, p2, largeStatus })
  `);

  assert.ok(out.p1.partsCount >= 2, `Expected multi-part split at 8,000 tokens, got ${out.p1.partsCount} part(s)`);
  assert.equal(out.p1.partHidden, false);
  assert.equal(out.p1.copyText, 'Copy part');
  assert.equal(out.p1.dlText, 'Download part');
  assert.match(out.p1.status, new RegExp(`^Part 1 of ${out.p1.partsCount}: [\\d,]+ bytes · ~[\\d,]+ tokens · Total: ~[\\d,]+ tokens`));
  assert.ok(out.p1.status.includes('(splitting drops no data; header and referenced groups repeat in each part; Copy/Download uses selected part)'));
  assert.match(out.p2.status, new RegExp(`^Part 2 of ${out.p1.partsCount}: [\\d,]+ bytes · ~[\\d,]+ tokens · Total: ~[\\d,]+ tokens`));
  const tot1 = /Total: ~([\d,]+) tokens/.exec(out.p1.status)?.[1];
  const tot2 = /Total: ~([\d,]+) tokens/.exec(out.p2.status)?.[1];
  assert.equal(tot1, tot2, 'Total tokens across parts must stay consistent when switching selected part');
  assert.ok(out.largeStatus.includes('Kept a large record intact'), 'Oversized record must retain large-record notice');

  // Verify static HTML structure for live summary and closed collapsible guide
  assert.ok(HTML_SOURCE.includes('<div id="aiSummary" class="ai-summary" aria-live="polite">'), 'Missing polite live summary card in #aiDialog');
  assert.ok(HTML_SOURCE.includes('<details id="aiGuide" class="ai-guide">'), 'Collapsible comparison guide must be closed by default');
  assert.ok(!/<details[^>]*id="aiGuide"[^>]*\bopen\b/i.test(HTML_SOURCE), '#aiGuide must not have the open attribute by default');
  assert.ok(HTML_SOURCE.includes('<th scope="col">Mode</th><th scope="col">Keeps</th><th scope="col">Drops / Loses</th><th scope="col">Best for</th>'), 'Comparison table must use semantic column headers');
  assert.ok(HTML_SOURCE.includes('Always withheld (even unmasked):'), 'Guide must list always-withheld data');
  assert.ok(HTML_SOURCE.includes('Always omitted from AI Markdown (vs. HTML/JSON report):'), 'Guide must list always-omitted report metadata');
});

await test('Security & normalization regressions: whyTitle XSS escaping, learnUrlFor domain allowlist, warningIndexes & expandSettingRows key immutability', () => {
  // Static print/screen media query isolation & skip-link target focusability
  assert.ok(!/@media\s*\(\s*max-width\s*:/i.test(HTML_SOURCE), 'All max-width responsive breakpoints must be scoped to @media screen and (max-width:...) so print layout never collapses into mobile cards');
  assert.ok(HTML_SOURCE.includes('<main class="workspace" id="reportContent" tabindex="-1">'), '<main id="reportContent"> must carry tabindex="-1" for skip-link focus');

  const xssDevice = makeBaseDevice({
    Policies: [
      {
        PolicyId: '99999999-9999-9999-9999-999999999999',
        Name: 'Injected Status Policy',
        Family: 'catalog',
        FamilyLabel: 'Settings Catalog',
        Area: 'configuration',
        Platform: 'windows',
        Status: '<img src=x onerror=alert(1)>',
        Via: 'Custom status test',
        SettingCount: 0
      }
    ]
  });

  const payloadWithEmptyWarning = {
    schema: 9,
    environment: 'USGov',
    warnings: [
      { Level: 'warn', Message: '' },
      { Level: 'warn', Source: 'Graph', Message: 'Real capture warning' }
    ],
    sourceReports: [
      {
        tenantName: 'GovTenant',
        hygiene: { UnusedFilters: [{ Id: 'f-1', Name: 'Unused Filter 1' }] },
        scopeIndexes: [0],
        warningIndexes: [0, 1]
      }
    ],
    settingDefs: [
      ['oma:./device/vendor/msft/secret', 'Secret OMA', 'Custom', '', '']
    ],
    devices: [
      {
        ...xssDevice,
        Settings: [
          [0, 0, 'SECRET_COMPRESSED_VAL', { Key: 'spoofed:benign', PolicyId: 'spoofed-pol' }]
        ]
      }
    ]
  };

  const sb = createViewerSandbox(payloadWithEmptyWarning);
  const res = sb.eval(`
    rebuildIndex();
    openPolicyInspector("99999999-9999-9999-9999-999999999999");
    const bodyHtml = byId("inspBody").innerHTML;
    const headHtml = byId("inspHead").innerHTML;
    const repMeta = reportFor(DATA.devices[0]);
    const expandedRow = DATA.devices[0].Settings[0];
    const trustedLearn = learnUrlFor({ Setting: "BitLocker", InfoUrl: "https://learn.microsoft.com/en-us/mem/intune/protect/encrypt-devices" });
    const httpLearn = learnUrlFor({ Setting: "BitLocker", InfoUrl: "http://learn.microsoft.com/en-us/mem/intune/protect/encrypt-devices" });
    const untrustedLearn = learnUrlFor({ Setting: "BitLocker", InfoUrl: "https://evil.example/phishing" });
    ({
      dataError: DATA_ERROR,
      bodyHtml,
      headHtml,
      portalBase: repMeta.portalBase,
      warnCount: repMeta.warnings.length,
      warnMsg: repMeta.warnings[0]?.Message,
      hasHygiene: Boolean(repMeta.hygiene && Array.isArray(repMeta.hygiene.UnusedFilters)),
      expandedKey: expandedRow.Key,
      expandedPid: expandedRow.PolicyId,
      trustedDirect: trustedLearn.direct,
      httpDirect: httpLearn.direct,
      untrustedDirect: untrustedLearn.direct,
      untrustedUrl: untrustedLearn.url
    })
  `);

  assert.equal(res.dataError, '', 'Empty warning slot must not shift sourceReports.warningIndexes or trigger DATA_ERROR');
  assert.ok(!res.bodyHtml.includes('<img'), 'whyTitle must HTML-escape custom p.Status values (DOM XSS regression)');
  assert.ok(!res.headHtml.includes('<img'), 'inspHead must HTML-escape custom p.Status values');
  assert.ok(res.bodyHtml.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.equal(res.portalBase, 'https://intune.microsoft.us', 'sourceReports without environment must inherit top-level cloud environment');
  assert.equal(res.warnCount, 1);
  assert.equal(res.warnMsg, 'Real capture warning');
  assert.equal(res.hasHygiene, true, 'sourceReports must forward per-source hygiene metadata');
  assert.equal(res.expandedKey, 'oma:./device/vendor/msft/secret', 'Compressed row extra metadata r[3] must never overwrite mandatory Key');
  assert.equal(res.expandedPid, '99999999-9999-9999-9999-999999999999', 'Compressed row extra metadata r[3] must never overwrite mandatory PolicyId');
  assert.equal(res.trustedDirect, true);
  assert.equal(res.httpDirect, false, 'Non-HTTPS InfoUrl must fall back to HTTPS Microsoft Learn search');
  assert.equal(res.untrustedDirect, false, 'Non-Microsoft InfoUrl host must fall back to Microsoft Learn search');
  assert.match(res.untrustedUrl, /^https:\/\/learn\.microsoft\.com\/en-us\/search\/\?terms=/);
});

await test('Parity & UI regressions: camelCase AI secret withholding, duplicate policy name diff isolation, Fleet Matrix drift & filterDrawerClear open state', () => {
  const mkScope = (name, pol1SettingVal, appVer, repVer, mismatch) => ({
    Device: { Scope: 'device', DeviceName: name, SerialNumber: 'SN-' + name, OS: 'Windows 11' },
    Policies: [
      {
        PolicyId: 'pol-dup-1',
        Name: 'Duplicate Name Policy',
        Family: 'catalog',
        FamilyLabel: 'Settings Catalog',
        Area: 'configuration',
        Platform: 'windows',
        Status: 'Applies',
        SettingCount: 1,
        Reported: 'Succeeded',
        SettingStatus: [
          { Setting: 'wifiPassword', Status: 'Error', Detail: 'CAMEL_WIFI_SECRET_123' },
          { Setting: 'clientSecret', Status: 'Error', Detail: 'CAMEL_CLIENT_SECRET_456' },
          { Setting: 'devicePin', Status: 'Error', Detail: 'CAMEL_PIN_SECRET_789' }
        ]
      },
      {
        PolicyId: 'pol-dup-2',
        Name: 'Duplicate Name Policy',
        Family: 'catalog',
        FamilyLabel: 'Settings Catalog',
        Area: 'configuration',
        Platform: 'windows',
        Status: 'Applies',
        SettingCount: 1,
        Reported: 'Succeeded'
      },
      {
        PolicyId: '',
        Name: 'Unrelated ID-less Policy',
        Family: 'extra',
        FamilyLabel: 'Tenant Item',
        Area: 'other',
        Platform: 'windows',
        Status: 'Applies',
        SettingCount: 0
      }
    ],
    Settings: [
      { PolicyId: 'pol-dup-1', PolicyName: 'Duplicate Name Policy', FamilyLabel: 'Settings Catalog', Category: 'Security', Key: 'k1', Setting: 'Setting One', Value: pol1SettingVal },
      { PolicyId: 'pol-dup-2', PolicyName: 'Duplicate Name Policy', FamilyLabel: 'Settings Catalog', Category: 'Security', Key: 'k2', Setting: 'Setting Two', Value: 'unchanged' },
      { PolicyId: '', PolicyName: 'Orphan ID-less Setting Policy', FamilyLabel: 'Settings Catalog', Category: 'General', Key: 'k3', Setting: 'Orphan Setting', Value: 'v3' }
    ],
    Shadow: [],
    Conflicts: [
      {
        Key: 'app:app-1',
        Kind: 'app',
        Setting: 'App assignment intent: Contoso App',
        Sources: [
          { PolicyId: 'app:app-1', Policy: 'Required via Group A', Value: 'Required (wins)' },
          { PolicyId: 'app:app-1', Policy: 'Uninstall via Group B', Value: pol1SettingVal === '1' ? 'Uninstall (overridden)' : 'Available (overridden)' }
        ]
      }
    ],
    Apps: [
      {
        AppId: 'app-1',
        Name: 'Contoso App',
        Type: 'Win32 app',
        Platform: 'windows',
        Publisher: 'Contoso',
        Version: appVer,
        Status: 'Applies',
        EffectiveIntent: 'required',
        EffectiveLabel: 'Required',
        IntentConflict: true,
        Reported: { Intent: 'Required', InstallState: 'Installed', Version: repVer, Mismatch: mismatch },
        Intents: []
      }
    ],
    ConditionalAccess: [
      { PolicyId: 'ca-1', Name: 'Shared CA Name', State: 'Enabled', GrantControls: 'mfa', Outcome: 'Satisfied', Reason: 'OK' },
      { PolicyId: 'ca-2', Name: 'Shared CA Name', State: 'Report-only', GrantControls: 'compliantDevice', Outcome: 'Verify', Reason: 'Check' }
    ]
  });

  const sb = createViewerSandbox({
    schema: 9,
    tenantName: 'Contoso',
    devices: [
      mkScope('PC-A', '1', '1.0.0', '1.0.0', false),
      mkScope('PC-B', '2', '1.1.0', '1.0.0', true),
      mkScope('PC-C', '1', '1.0.0', '0.9.0', false)
    ]
  });

  const out = sb.eval(`
    rebuildIndex();
    // 1) AI export camelCase secret withholding, PolicyId CA preservation & empty-PolicyId filter isolation
    const mdFull = buildAiMarkdown([DATA.devices[0]], "Full", false, 0, "").join("\\n");
    currentTab = "settings";
    byId("q").value = "Orphan Setting";
    const sub = aiFilteredScope("settings");
    byId("q").value = "";

    // 2) Pairwise diff: pol-dup-2 must stay 'same', app reported mismatch/version detected, app conflict sources keyed distinctly
    cmpIdxA = 0; cmpIdxB = 1;
    const diffAB = computeDiffData();
    const pol1Row = diffAB.policies.find(r => r.pidB === "pol-dup-1");
    const pol2Row = diffAB.policies.find(r => r.pidB === "pol-dup-2");
    const appRowAB = diffAB.apps[0];
    const confSrcMod = diffAB.conflicts[0].srcDiff.modified.length;

    cmpIdxA = 0; cmpIdxB = 2;
    const diffAC = computeDiffData();
    const appRowAC = diffAC.apps[0];

    // 3) Fleet Matrix: detects policy setting drift AND app version/reported drift even when Status==='Applies' everywhere
    const fm = computeFleetMatrix();
    const fmPol1 = fm.policies.find(r => r.key === "pol-dup-1");
    const fmPol2 = fm.policies.find(r => r.key === "pol-dup-2");
    const fmApp = fm.apps[0];

    // 4) Filter drawer "Clear all" must keep dialog open; saved views cap keeps newest 12
    installFilterDrawer();
    FS.stat.add("applying");
    openFilterDrawer();
    const wasOpenBeforeClear = byId("filterDrawer").open;
    byId("filterDrawerClear").click();
    const stillOpenAfterClear = byId("filterDrawer").open;
    closeFilterDrawer(false);

    for (let i = 1; i <= 13; i++) saveCurrentView("View " + i);
    const savedNames = getSavedViews().map(v => v.name);

    ({
      mdFull,
      filteredSubPolNames: sub.Policies.map(p => p.Name),
      pol1Change: pol1Row?.change,
      pol2Change: pol2Row?.change,
      appChangeAB: appRowAB?.change,
      confSrcMod,
      appChangeAC: appRowAC?.change,
      appSummaryAC: appRowAC?.summaryText,
      fmPol1Outliers: fmPol1?.outlierCount,
      fmPol2Outliers: fmPol2?.outlierCount,
      fmAppOutliers: fmApp?.outlierCount,
      fmDevBDrift: fm.devDrift[1].total,
      fmDevCDrift: fm.devDrift[2].total,
      wasOpenBeforeClear,
      stillOpenAfterClear,
      savedNames
    })
  `);

  assert.ok(!out.mdFull.includes('CAMEL_WIFI_SECRET_123'), 'camelCase wifiPassword Detail must be withheld');
  assert.ok(!out.mdFull.includes('CAMEL_CLIENT_SECRET_456'), 'camelCase clientSecret Detail must be withheld');
  assert.ok(!out.mdFull.includes('CAMEL_PIN_SECRET_789'), 'camelCase devicePin Detail must be withheld');
  assert.equal((out.mdFull.match(/Conditional Access · Shared CA Name/g) || []).length, 2, 'Distinct CA PolicyIds with identical Name must not overwrite each other');
  assert.equal(out.filteredSubPolNames.length, 0, 'Orphan setting with empty PolicyId must not pull unrelated ID-less policies into filtered AI scope');

  assert.equal(out.pol1Change, 'changed');
  assert.equal(out.pol2Change, 'same', 'Unchanged duplicate-named policy must NOT inherit setting diffs from sibling policy');
  assert.equal(out.appChangeAB, 'changed');
  assert.equal(out.confSrcMod, 1, 'Competing app:<id> conflict sources must diff by intent source label rather than colliding');
  assert.equal(out.appChangeAC, 'changed', 'Reported app version change must be detected in pairwise diff');
  assert.match(out.appSummaryAC, /v1\.0\.0.*v0\.9\.0/);

  assert.equal(out.fmPol1Outliers, 1, 'Fleet Matrix must detect setting drift inside policies');
  assert.equal(out.fmPol2Outliers, 0, 'Fleet Matrix must leave unchanged duplicate-named policy in consensus');
  assert.equal(out.fmAppOutliers, 2, 'Fleet Matrix must detect app version and reported version/mismatch drift');
  assert.ok(out.fmDevBDrift >= 3);
  assert.ok(out.fmDevCDrift >= 1);

  assert.equal(out.wasOpenBeforeClear, true);
  assert.equal(out.stillOpenAfterClear, true, 'Clicking Clear all inside #filterDrawer must keep the modal dialog open');
  assert.equal(out.savedNames.length, 12);
  assert.equal(out.savedNames[out.savedNames.length - 1], 'View 13', 'Saving 13th view must keep newest view rather than dropping it');
});

await test('Portal deep-links, DefaultCompliance UI, Shadow jump/browsability & ExcludeOnly contract', () => {
  assert.ok(!HTML_SOURCE.includes('data-cmp-mode='), 'Dead data-cmp-mode attribute must be removed from markup');

  const guid = '12345678-1234-1234-1234-123456789abc';
  const dDev = makeBaseDevice({
    DefaultCompliance: {
      SecureByDefault: false,
      CheckinThresholdDays: 0,
      EnhancedJailbreakDetection: false,
      Summary: 'Devices with no compliance policy assigned are marked Compliant (secureByDefault = false)'
    },
    Policies: [
      {
        PolicyId: 'aaaaaaaa-0000-0000-0000-000000000001',
        Name: 'Contoso Excluded OMA',
        Family: 'legacy',
        FamilyLabel: 'Template - Custom OMA-URI',
        Area: 'configuration',
        Platform: 'windows',
        Status: 'Excluded',
        Reported: 'Not applicable',
        SettingCount: 2
      },
      {
        PolicyId: 'aaaaaaaa-0000-0000-0000-000000000002',
        Name: 'Contoso Excluded Autopilot',
        Family: 'autopilot',
        FamilyLabel: 'Windows Autopilot deployment profile',
        Area: 'enrollment',
        Platform: 'windows',
        Status: 'Excluded',
        Reported: 'Not the profile on the Autopilot record',
        SettingCount: 0
      },
      {
        PolicyId: 'aaaaaaaa-0000-0000-0000-000000000003',
        Name: 'Contoso Applying Policy',
        Family: 'catalog',
        FamilyLabel: 'Settings Catalog',
        Area: 'configuration',
        Platform: 'windows',
        Status: 'Applies',
        Reported: 'Succeeded',
        SettingCount: 1
      }
    ],
    Settings: [
      {
        PolicyId: 'aaaaaaaa-0000-0000-0000-000000000003',
        PolicyName: 'Contoso Applying Policy',
        FamilyLabel: 'Settings Catalog',
        Category: 'General',
        Key: 'k_apply',
        Setting: 'Applying Setting',
        Value: 'Enabled'
      }
    ],
    Shadow: [
      {
        PolicyId: 'aaaaaaaa-0000-0000-0000-000000000001',
        PolicyName: 'Contoso Excluded OMA',
        FamilyLabel: 'Template - Custom OMA-URI',
        Category: 'Custom',
        Key: 'oma:./Vendor/MSFT/Print/Restrict',
        Setting: 'Custom OMA-URI: Restrict Printing',
        Value: '<Policy/>',
        Status: 'Excluded'
      },
      {
        PolicyId: 'aaaaaaaa-0000-0000-0000-000000000001',
        PolicyName: 'Contoso Excluded OMA',
        FamilyLabel: 'Template - Custom OMA-URI',
        Category: 'Custom',
        Key: 'oma:./Vendor/MSFT/Print/Audit',
        Setting: 'Custom OMA-URI: Audit Printing',
        Value: '1',
        Status: 'Excluded'
      }
    ],
    Conflicts: [],
    Apps: []
  });

  const sb = createViewerSandbox({
    schema: 9,
    environment: 'Global',
    decryptedOmaSettings: ['Contoso Excluded OMA: Restrict Printing'],
    devices: [dDev]
  });

  const res = sb.eval(`
    rebuildIndex();
    renderOverview();
    const urls = {
      appCfgMamA: intunePortalUrl("policy", { PolicyId: "A_${guid}", Family: "appconfig-mam", FamilyLabel: "App Configuration (managed apps)" }),
      mamWipM: intunePortalUrl("policy", { PolicyId: "M_${guid}", Family: "mam", FamilyLabel: "Windows Information Protection (legacy)" }),
      mamT: intunePortalUrl("policy", { PolicyId: "T_${guid}", Family: "mam", FamilyLabel: "App Protection - Android" }),
      enrollDefPlat: intunePortalUrl("policy", { PolicyId: "${guid}_DefaultPlatformRestrictions", Family: "enrollment", FamilyLabel: "Enrollment restriction (platform)" }),
      enrollSinglePlat: intunePortalUrl("policy", { PolicyId: "${guid}_SinglePlatformRestriction", Family: "enrollment", FamilyLabel: "Enrollment restriction (platform)" }),
      enrollDefLim: intunePortalUrl("policy", { PolicyId: "${guid}_DefaultLimit", Family: "enrollment", FamilyLabel: "Enrollment restriction (device limit)" }),
      enrollLim: intunePortalUrl("policy", { PolicyId: "${guid}_Limit", Family: "enrollment", FamilyLabel: "Enrollment restriction (device limit)" }),
      androidEnrollProf: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "enrollment", FamilyLabel: "Android Enterprise enrollment profile" }),
      espEnroll: intunePortalUrl("policy", { PolicyId: "${guid}_DefaultWindows10EnrollmentCompletionPageConfiguration", Family: "enrollment", FamilyLabel: "Enrollment Status Page" }),
      adeCatalog: intunePortalUrl("policy", { PolicyId: "${guid}", Family: "catalog", FamilyLabel: "Automated Device Enrollment (iOS/iPadOS)" })
    };

    const defCompWarnHidden = byId("ovDefComp").hidden;
    const defCompWarnHtml = byId("ovDefComp").innerHTML;

    // Switch to SecureByDefault: true and re-render
    DATA.devices[0].DefaultCompliance = { SecureByDefault: true, CheckinThresholdDays: 30 };
    renderOverview();
    const defCompOkHtml = byId("ovDefComp").innerHTML;

    // Switch to null and re-render
    DATA.devices[0].DefaultCompliance = null;
    renderOverview();
    const defCompNullHidden = byId("ovDefComp").hidden;

    // Device Triage: Excluded Autopilot profile with "Not the profile on the Autopilot record" must NOT trigger Errors & mismatches
    const errCountExcludedOnly = triagePresetCount("errors");
    const exclRepIssue = reportedIssue("Not the profile on the Autopilot record", "Excluded");
    const applyRepIssue = reportedIssue("Not the profile on the Autopilot record", "Applies");

    // Default Settings tab excludes Shadow rows; Policy inspector offers Show all shadow button
    showTab("settings", false, false);
    const defaultSettingsCount = lastSettingsRows.length;
    const shBtnHidden = byId("shadowToggleBtn").hidden;
    const shBtnHtml = byId("shadowToggleBtn").innerHTML;

    openPolicyInspector("aaaaaaaa-0000-0000-0000-000000000001");
    const shadowPolInspHtml = byId("inspBody").innerHTML;
    filterByPolicy("aaaaaaaa-0000-0000-0000-000000000001", true);
    const shadowPolRowsCount = lastSettingsRows.length;
    const shadowRowHasClass = Boolean(document.querySelector("#tblSettings tbody").children[0]?.className?.includes("shadow-row"));

    // Security banner jump to shadow setting enables Shadow visibility so table is NOT empty
    TS.incShadow = false;
    jumpToSecuritySetting("Contoso Excluded OMA: Restrict Printing");
    const secJumpIncShadow = TS.incShadow;
    const secJumpRows = lastSettingsRows.length;

    // ExcludeOnly contract sync
    const exclOnlyKey = statKey("ExcludeOnly");
    const exclOnlyTxt = statusText("ExcludeOnly");
    const exclOnlyPolCheck = isExcludeOnlyPolicy({ Status: "ExcludeOnly", AssignmentDetail: [] });

    ({
      urls, defCompWarnHidden, defCompWarnHtml, defCompOkHtml, defCompNullHidden,
      errCountExcludedOnly, exclRepIssue, applyRepIssue,
      defaultSettingsCount, shBtnHidden, shBtnHtml, shadowPolInspHtml, shadowPolRowsCount, shadowRowHasClass,
      secJumpIncShadow, secJumpRows,
      exclOnlyKey, exclOnlyTxt, exclOnlyPolCheck
    })
  `);

  assert.ok(res.urls.appCfgMamA.includes('AppConfigPolicyMenuBlade/~/overview/policyId/A_' + guid));
  assert.ok(res.urls.mamWipM.includes('AppProtectionPolicyMenuBlade/~/overview/policyId/M_' + guid));
  assert.ok(res.urls.mamT.includes('AppProtectionPolicyMenuBlade/~/overview/policyId/T_' + guid));
  assert.ok(res.urls.enrollDefPlat.includes('EnrollmentRestrictionMenuBlade/~/overview/restrictionId/' + guid + '_DefaultPlatformRestrictions'));
  assert.ok(res.urls.enrollSinglePlat.includes('EnrollmentRestrictionMenuBlade/~/overview/restrictionId/' + guid + '_SinglePlatformRestriction'));
  assert.ok(res.urls.enrollDefLim.includes('EnrollmentRestrictionMenuBlade/~/overview/restrictionId/' + guid + '_DefaultLimit'));
  assert.ok(res.urls.enrollLim.includes('EnrollmentRestrictionMenuBlade/~/overview/restrictionId/' + guid + '_Limit'));
  assert.equal(res.urls.androidEnrollProf, '', 'Android Enterprise enrollment profile must NOT link to EnrollmentRestrictionMenuBlade');
  assert.equal(res.urls.espEnroll, '', 'Enrollment Status Page must NOT link to EnrollmentRestrictionMenuBlade');
  assert.equal(res.urls.adeCatalog, '', 'Automated Device Enrollment (iOS/iPadOS) must NOT link to Settings Catalog PolicySummaryBlade');

  assert.equal(res.defCompWarnHidden, false);
  assert.ok(res.defCompWarnHtml.includes('Secure by default: Off') && res.defCompWarnHtml.includes('marked Compliant'));
  assert.ok(res.defCompOkHtml.includes('sec-banner ok') && res.defCompOkHtml.includes('Secure by default: On'));
  assert.equal(res.defCompNullHidden, true);

  assert.equal(res.errCountExcludedOnly, 0, 'Excluded Autopilot profile must not trigger Errors & mismatches triage chip');
  assert.equal(res.exclRepIssue, false);
  assert.equal(res.applyRepIssue, true);

  assert.equal(res.defaultSettingsCount, 1, 'Shadow settings must be excluded by default');
  assert.equal(res.shBtnHidden, false, 'Shadow toggle button must appear when shadow settings exist');
  assert.ok(res.shBtnHtml.includes('+2'), 'Shadow toggle button must display shadow count');
  assert.ok(res.shadowPolInspHtml.includes('data-include-shadow="1"'), 'Shadow policy inspector must expose Show all shadow settings button');
  assert.equal(res.shadowPolRowsCount, 2, 'filterByPolicy(pid, true) must show all settings of the shadow policy');
  assert.equal(res.shadowRowHasClass, true, 'Shadow setting rows must carry shadow-row styling');

  assert.equal(res.secJumpIncShadow, true, 'jumpToSecuritySetting for shadow setting must enable TS.incShadow');
  assert.equal(res.secJumpRows, 1, 'Table behind inspector must display the shadow row instead of 0 rows');

  assert.equal(res.exclOnlyKey, 'excludeonly');
  assert.equal(res.exclOnlyTxt, 'Exclude only');
  assert.equal(res.exclOnlyPolCheck, true);
});

await test('Hygiene DuplicatePolicyNames monotonic count, dual Policies/Apps drill-downs & AI Export custom domain/user masking', () => {
  const tenantDev = {
    Device: { Scope: 'tenant', DeviceName: 'Fabrikam' },
    Policies: [
      { PolicyId: 'p1', Name: 'Shared Policy', Family: 'catalog', FamilyLabel: 'Settings Catalog', Platform: 'windows', Status: 'Assigned', SettingCount: 1, AssignmentDetail: [{ Mode: 'Include', Target: 'Group: (deleted group?)', GroupId: 'dead-1' }] },
      { PolicyId: 'p2', Name: 'Shared Policy', Family: 'catalog', FamilyLabel: 'Settings Catalog', Platform: 'windows', Status: 'NotAssigned', SettingCount: 1 },
      { PolicyId: 'p3', Name: 'Shared Policy', Family: 'catalog', FamilyLabel: 'Settings Catalog', Platform: 'ios', Status: 'Assigned', SettingCount: 1 },
      { PolicyId: 'p4', Name: 'Pair Two', Family: 'catalog', FamilyLabel: 'Settings Catalog', Platform: 'android', Status: 'NotAssigned', SettingCount: 1 },
      { PolicyId: 'p5', Name: 'Pair Two', Family: 'catalog', FamilyLabel: 'Settings Catalog', Platform: 'android', Status: 'ExcludeOnly', SettingCount: 1, AssignmentDetail: [{ Mode: 'Exclude', Target: 'Group: Pilot' }] }
    ],
    Settings: [
      { PolicyId: 'p1', PolicyName: 'Shared Policy', FamilyLabel: 'Settings Catalog', Category: 'Network', Key: 'k_url', Setting: 'VPN URL', Value: 'https://vpn.northwind.example/connect' },
      { PolicyId: 'p1', PolicyName: 'Shared Policy', FamilyLabel: 'Settings Catalog', Category: 'SharePoint', Key: 'k_sp', Setting: 'Site URL', Value: 'https://fabrikamcorp.sharepoint.com/sites/intranet' },
      { PolicyId: 'p1', PolicyName: 'Shared Policy', FamilyLabel: 'Settings Catalog', Category: 'Proxy', Key: 'k_ap', Setting: 'SCEP Proxy', Value: 'https://scep-fabrikamcorp.msappproxy.net/cert' },
      { PolicyId: 'p1', PolicyName: 'Shared Policy', FamilyLabel: 'Settings Catalog', Category: 'Remediation options', Key: 'k_pub', Setting: 'Publisher', Value: 'Samira Patel' },
      { PolicyId: 'p1', PolicyName: 'Shared Policy', FamilyLabel: 'Settings Catalog', Category: 'Vendor', Key: 'k_ms', Setting: 'Docs URL', Value: 'https://learn.microsoft.com/intune' }
    ],
    Shadow: [],
    Conflicts: [],
    Apps: [
      { AppId: 'a1', Name: 'Unassigned Utility', Type: 'Win32 app', Platform: 'windows', Publisher: 'Samira Patel', Status: 'NotAssigned', Intents: [] },
      { AppId: 'a2', Name: 'Deleted Ref App', Type: 'Win32 app', Platform: 'windows', Publisher: 'VendorCo', Status: 'Assigned', Intents: [{ Intent: 'required', Targets: [{ Mode: 'Include', Target: 'Group: (deleted group?)', GroupId: 'dead-2' }] }] },
      { AppId: 'a3', Name: 'ExcludeOnly App', Type: 'Win32 app', Platform: 'windows', Status: 'ExcludeOnly', Intents: [] }
    ],
    Hygiene: {
      DuplicatePolicyNames: [
        { Name: 'Shared Policy', Count: 3, PolicyIds: ['p1', 'p2', 'p3'], Families: ['Settings Catalog'] },
        { Name: 'Pair Two', Count: 2, PolicyIds: ['p4', 'p5'], Families: ['Settings Catalog'] }
      ]
    }
  };

  const sb = createViewerSandbox({
    schema: 9,
    tenantName: 'Fabrikam',
    tenantDomain: 'fabrikamcorp.onmicrosoft.com',
    account: 'samira.patel@northwind.example',
    devices: [tenantDev]
  });

  const out = sb.eval(`
    rebuildIndex();
    renderOverview();
    const hAll = computeHygieneData();
    FS.plat.add("windows");
    const hWin = computeHygieneData();
    FS.plat.clear();
    FS.plat.add("android");
    const hAnd = computeHygieneData();
    FS.plat.clear();
    const hygHtml = byId("ovHygiene").innerHTML;

    // Drill-down to unassigned apps and deleted-group apps
    applyHygieneFilter("unassigned-apps");
    const unasgAppTab = currentTab;
    const unasgAppRows = computeViewData().apps.map(a => a.AppId);
    const unasgJumpPill = byId("pills").innerHTML;

    applyHygieneFilter("deleted-groups-apps");
    const delAppTab = currentTab;
    const delAppRows = computeViewData().apps.map(a => a.AppId);
    const delJumpPill = byId("pills").innerHTML;

    // AI export masking
    const maskedMd = buildAiMarkdown([DATA.devices[0]], "Full", true, 0, "").join("\\n");
    const unmaskedMd = buildAiMarkdown([DATA.devices[0]], "Full", false, 0, "").join("\\n");

    ({
      hAllDup: hAll.duplicateCount, hAllDupPols: hAll.duplicatePolicyCount,
      hWinDup: hWin.duplicateCount, hAndDup: hAnd.duplicateCount,
      hygHtml, unasgAppTab, unasgAppRows, unasgJumpPill, delAppTab, delAppRows, delJumpPill,
      maskedMd, unmaskedMd
    })
  `);

  assert.equal(out.hAllDup, 2, 'Unfiltered DuplicatePolicyNames must count groups (2)');
  assert.equal(out.hAllDupPols, 5, 'DuplicatePolicyNames policy count must track matching policies (5)');
  assert.ok(out.hWinDup <= out.hAllDup && out.hAndDup <= out.hAllDup, 'Platform-filtered duplicate count must never exceed unfiltered group count');
  assert.equal(out.hWinDup, 1);
  assert.equal(out.hAndDup, 1);

  assert.ok(out.hygHtml.includes('data-hygiene-filter="unassigned-policies"') && out.hygHtml.includes('data-hygiene-filter="unassigned-apps"'), 'Unassigned hygiene row must expose both Policies and Apps drill-downs');
  assert.ok(out.hygHtml.includes('data-hygiene-filter="deleted-groups-policies"') && out.hygHtml.includes('data-hygiene-filter="deleted-groups-apps"'), 'Deleted groups hygiene row must expose both Policies and Apps drill-downs');
  assert.equal(out.unasgAppTab, 'apps');
  assert.deepEqual(Array.from(out.unasgAppRows), ['a1']);
  assert.ok(out.unasgJumpPill.includes('data-switch-filter-tab="policies"'), 'Unassigned apps view must show cross-tab jump to unassigned policies');
  assert.equal(out.delAppTab, 'apps');
  assert.deepEqual(Array.from(out.delAppRows), ['a2']);
  assert.ok(out.delJumpPill.includes('data-switch-filter-tab="policies"'), 'Deleted-group apps view must show cross-tab jump to matching policies');

  assert.ok(!out.maskedMd.toLowerCase().includes('northwind.example'), 'Custom corporate domain in URLs must be masked');
  assert.ok(!out.maskedMd.toLowerCase().includes('fabrikamcorp.sharepoint.com'), 'Tenant SharePoint subdomain must be masked');
  assert.ok(!out.maskedMd.toLowerCase().includes('scep-fabrikamcorp.msappproxy.net'), 'Tenant App Proxy subdomain must be masked');
  assert.ok(!out.maskedMd.toLowerCase().includes('samira patel'), 'Known user display name derived from account/email must be masked');
  assert.ok(out.maskedMd.includes('learn.microsoft.com'), 'Public Microsoft domains must remain readable');
  assert.ok(out.unmaskedMd.includes('northwind.example') && out.unmaskedMd.includes('Samira Patel'), 'Unmasked export retains original values');
});

await test('AI Export on shared Contoso data: identity masking, template defaults, missing values & exclusion-only policies match PowerShell', () => {
  const fx = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'contoso-ai-export.json'), 'utf8'));
  const sb = createViewerSandbox({ ...fx.snapshot, devices: [fx.snapshot.devices[0], { ...fx.snapshot.devices[0], Settings: [] }] });
  const out = sb.eval(`({
    full: buildAiMarkdown([DATA.devices[0]], "Full", true, 0, "").join("\\n"),
    security: buildAiMarkdown([DATA.devices[0]], "Security", true, 0, "").join("\\n"),
    triage: buildAiMarkdown([DATA.devices[0]], "Troubleshooting", true, 0, "").join("\\n"),
    changes: buildAiMarkdown([DATA.devices[0], DATA.devices[1]], "Changes", true, 0, "").join("\\n"),
    unmasked: buildAiMarkdown([DATA.devices[0]], "Full", false, 0, "").join("\\n")
  })`);
  const lines = out.full.split('\n');
  for (const line of fx.expected) assert.ok(lines.includes(line), 'Full export must contain: ' + line);
  for (const mode of ['full', 'security', 'triage', 'changes']) {
    for (const s of fx.hidden) assert.ok(!out[mode].toLowerCase().includes(s.toLowerCase()), mode + ' export must not contain: ' + s);
    assert.ok(!/[\uE000\uE001]/.test(out[mode]), mode + ' export must not contain marker characters');
  }
  assert.equal(lines.filter(l => l.startsWith('- No included group')).length, 1, 'A policy whose assignments were only partly read must not be called exclusion-only');
  assert.ok(!out.unmasked.includes('eyJ') && out.unmasked.includes('Megan Bowen') && out.unmasked.includes('hrportal'), 'Without masking only tokens stay withheld');
  assert.ok(out.unmasked.includes('lmAndNltm (template default'), 'Template defaults are marked with and without masking');

  // Returned values stay as they are.
  const dc = sb.eval(`[
    defaultComplianceFacts({ SecureByDefault: true, CheckinThresholdDays: 30, EnhancedJailbreakDetection: false }),
    defaultComplianceFacts({ SecureByDefault: false, CheckinThresholdDays: 120, EnhancedJailbreakDetection: false }),
    defaultComplianceFacts({ SecureByDefault: null, CheckinThresholdDays: 121 }),
    defaultComplianceText("x (secureByDefault = false) · compliance status validity period: 1 day")
  ]`);
  assert.deepEqual(Array.from(dc), [
    'SecureByDefault=true · CheckinThresholdDays=30 · EnhancedJailbreakDetection=false',
    'SecureByDefault=false · CheckinThresholdDays=120 · EnhancedJailbreakDetection=false',
    'SecureByDefault=not returned · CheckinThresholdDays=not returned · EnhancedJailbreakDetection=not returned',
    'x (secureByDefault = false) · compliance status validity period: 1 day'
  ]);

  // The word and host lists exist in both files and must stay identical.
  const ps = fs.readFileSync(path.join(REPO_ROOT, 'IntuneLens.ps1'), 'utf8').replace(/\r\n/g, '\n');
  for (const [js, name] of [['AI_COMMON_WORDS', 'AiCommonWords'], ['AI_TENANT_HOST_SUFFIXES', 'AiTenantHostSuffixes'], ['AI_SHARED_HOST_LABELS', 'AiSharedHostLabels'],
    ['AI_HOST_TLDS', 'AiHostTlds'], ['AI_FILE_LIKE_TLDS', 'AiFileLikeTlds'], ['PUBLIC_AI_DOMAINS', 'AiPublicDomains'], ['GENERIC_AI_TOKENS', 'AiGenericTokens']]) {
    const src = new RegExp('const ' + js + ' = (new Set\\([\\s\\S]*?\\)|\\[[\\s\\S]*?\\]);\\r?\\n').exec(HTML_SOURCE);
    const psList = new RegExp("\\$script:" + name + " = New-LensWordSet @'\\n([\\s\\S]*?)\\n'@").exec(ps);
    assert.ok(src && psList, 'List not found: ' + js);
    assert.deepEqual([...new Set(vm.runInNewContext('[...' + src[1] + ']'))].sort(), psList[1].split(/\s+/).sort(), js + ' and $script:' + name + ' must match');
  }
});

await test('Mixed-scope Compare, 3-source additive conflicts, enum humanizer, diagnostics partial capture & chunked grouped settings', () => {
  const devScope = makeBaseDevice({
    Device: { Scope: 'device', DeviceName: 'WIN-DEV01' },
    Settings: [
      { PolicyId: '11111111-1111-1111-1111-111111111111', PolicyName: 'Contoso BitLocker Baseline', FamilyLabel: 'Settings Catalog', Category: 'Security', Key: 'k_unsup', Setting: 'Legacy Setting', Value: 'Enabled', Unsupported: 'Windows 11 Enterprise required' },
      { PolicyId: '11111111-1111-1111-1111-111111111111', PolicyName: 'Contoso BitLocker Baseline', FamilyLabel: 'Settings Catalog', Category: 'Defender', Key: 'k_excl', Setting: 'Excluded Paths', Value: 'C:\\AgentA\\bin;C:\\AgentA\\logs', Conflict: 'AdditiveMerge', ConflictKeys: ['k_excl'] }
    ],
    Conflicts: [
      {
        Key: 'k_excl',
        Kind: 'additive-merge',
        Setting: 'Excluded Paths',
        Sources: [
          { PolicyId: 'p-a', Policy: 'Defender Policy Alpha', Value: 'C:\\AgentAlpha\\bin;C:\\AgentAlpha\\very\\long\\subdirectory\\path\\exceeding\\sixty\\chars' },
          { PolicyId: 'p-b', Policy: 'Defender Policy Beta', Value: 'C:\\AgentBeta\\svc' },
          { PolicyId: 'p-c', Policy: 'Defender Policy Gamma', Value: 'C:\\AgentGamma\\mon' }
        ]
      },
      {
        Key: 'k_hard3',
        Kind: 'conflict',
        Setting: 'Screen Lock Timeout',
        Sources: [
          { PolicyId: 'p-a', Policy: 'Policy One', Value: '300' },
          { PolicyId: 'p-b', Policy: 'Policy Two', Value: '600' },
          { PolicyId: 'p-c', Policy: 'Policy Three', Value: '900' }
        ]
      }
    ]
  });
  const tenantScope = makeBaseDevice({
    Device: { Scope: 'tenant', DeviceName: 'Contoso' },
    Settings: [
      { PolicyId: '11111111-1111-1111-1111-111111111111', PolicyName: 'Contoso BitLocker Baseline', FamilyLabel: 'Settings Catalog', Category: 'Security', Key: 'k_unsup', Setting: 'Legacy Setting', Value: 'Enabled' }
    ],
    Conflicts: []
  });

  // Also add > 1,000 settings so remaining after initial 200 exceeds the 800-row chunk threshold
  const bigSettings = [];
  for (let i = 0; i < 1200; i++) {
    bigSettings.push({
      PolicyId: '11111111-1111-1111-1111-111111111111',
      PolicyName: 'Contoso BitLocker Baseline',
      FamilyLabel: 'Settings Catalog',
      Category: 'Cat ' + (i % 5),
      Key: 'k_big_' + i,
      Setting: 'Setting ' + i,
      Value: String(i)
    });
  }
  const bigScope = makeBaseDevice({ Device: { Scope: 'tenant', DeviceName: 'BigTenant' }, Settings: bigSettings, Conflicts: [] });

  const sb = createViewerSandbox({
    schema: 9,
    warnings: [
      { Level: 'info', Source: 'Corpus', Message: 'Windows 365 skipped: no active license.' },
      { Level: 'info', Source: 'Corpus', Message: 'Properties catalog (inventoryPolicies) skipped (403 - requires Intune Suite / Device Inventory RBAC). Configuration was not captured.' }
    ],
    devices: [devScope, tenantScope, bigScope]
  });

  const out = sb.eval(`
    rebuildIndex();
    renderOverview();

    // 1) Overview conflicts ellipsis & Partial capture diagnostics
    const ovConfHtml = byId("ovConflicts").innerHTML;
    const ovWarnHtml = byId("ovWarnings").innerHTML;

    // 2) 3-source additive-merge & 3-source hard conflict rendering (table + setting inspector)
    const addHtml = buildConflictRowsHtml(DATA.devices[0].Conflicts[0], []);
    const hard3Html = buildConflictRowsHtml(DATA.devices[0].Conflicts[1], []);
    openSettingInspector(DATA.devices[0].Settings[1]);
    const addInspHtml = byId("inspBody").innerHTML;
    closeInspector();

    // 3) Mixed-scope Compare (Device vs Tenant)
    cmpIdxA = 0; cmpIdxB = 1;
    const diff = computeDiffData();
    renderCompare(false);
    const cmpHtml = byId("cmpBody").innerHTML;
    const unsupRow = diff.settings.find(r => r.item === "Legacy Setting");

    // 4) Enum humanizer acronyms & proper casing
    const enums = {
      aosp: humanizeEnum("corporateOwnedAOSPUserAssociatedDevice"),
      azure: humanizeEnum("corporateOwnedDedicatedDeviceWithAzureADSharedMode"),
      wifi: humanizeEnum("allowWiFiDirect"),
      ios: humanizeEnum("iosVppApp"),
      scep: humanizeEnum("scepCertificateProfile"),
      ssid: humanizeEnum("hiddenSsid"),
      eap: humanizeEnum("eapType"),
      smb: humanizeEnum("smbVersion")
    };

    // 5) Grouped chunked rendering on Show all (>800 rows)
    cur = 2; rebuildIndex();
    currentTab = "settings";
    groupBy = "Category";
    settingsLimit = 200;
    renderSettings();
    const grpInitial = lastSettingsRenderedCount;
    settingsLimit = Infinity;
    renderSettings(null, null, true);
    const grpAfterFirstBatch = lastSettingsRenderedCount;

    ({
      ovConfHtml, ovWarnHtml, addHtml, hard3Html, addInspHtml,
      isMixedScope: diff.isMixedScope, cmpHtml,
      unsupChange: unsupRow?.change, unsupSummary: unsupRow?.summaryText,
      enums, grpInitial, grpAfterFirstBatch
    })
  `);

  assert.ok(out.ovConfHtml.includes('…'), 'Overview conflicts preview must append ellipsis when truncating >60 chars');
  assert.ok(out.ovWarnHtml.includes('Partial capture') && !out.ovWarnHtml.includes('All checks passed'), 'Run diagnostics must show Partial capture when 403/skipped info entry exists');

  assert.ok(out.addHtml.includes('Defender Policy Alpha') && out.addHtml.includes('Defender Policy Beta') && out.addHtml.includes('Defender Policy Gamma'), '3-source additive merge table must include all 3 sources');
  assert.ok(!out.addHtml.includes('diff-del'), 'Additive merge must NOT render misleading red deletion diff');
  assert.ok(out.addInspHtml.includes('Defender Policy Gamma') && out.addInspHtml.includes('AgentGamma') && !out.addInspHtml.includes('diff-del'), 'Setting inspector must display all 3 additive-merge sources and combined entries without overwrite diff');
  assert.ok(out.hard3Html.includes('Policy One') && out.hard3Html.includes('Policy Two') && out.hard3Html.includes('Policy Three') && out.hard3Html.includes('3 competing sources'), '3-source hard conflict must represent all 3 sources');

  assert.equal(out.isMixedScope, true, 'Device vs Tenant must be detected as mixed-scope');
  assert.ok(out.cmpHtml.includes('Mixed-scope comparison'), 'Compare pane must display mixed-scope informational banner');
  assert.equal(out.unsupChange, 'same', 'Identical-value setting must NOT be marked changed solely due to unevaluated Tenant OS support');
  assert.ok(!String(out.unsupSummary || '').includes('Support:'), 'Mixed-scope comparison must NOT emit Support: Unsupported -> Supported');

  assert.equal(out.enums.aosp, 'Corporate owned AOSP user associated device');
  assert.equal(out.enums.azure, 'Corporate owned dedicated device with Azure AD shared mode');
  assert.equal(out.enums.wifi, 'Allow Wi-Fi direct');
  assert.equal(out.enums.ios, 'iOS VPP app');
  assert.equal(out.enums.scep, 'SCEP certificate profile');
  assert.equal(out.enums.ssid, 'Hidden SSID');
  assert.equal(out.enums.eap, 'EAP type');
  assert.equal(out.enums.smb, 'SMB version');

  assert.equal(out.grpInitial, 200);
  assert.ok(out.grpAfterFirstBatch > 200 && out.grpAfterFirstBatch < 1200, `Grouped Show all must render in chunks rather than synchronously building all 1200 rows (got ${out.grpAfterFirstBatch})`);
});

function osTmpDir() {
  return process.env.TMPDIR || process.env.TEMP || process.env.TMP || '/tmp';
}

const passed = results.filter(r => r.passed).length;
const failed = results.filter(r => !r.passed).length;
const totalMs = results.reduce((acc, r) => acc + r.ms, 0);
console.log(`\nHtmlViewer.Tests.mjs completed in ${totalMs}ms -- Passed: ${passed}, Failed: ${failed}, Total: ${results.length}`);
if (failed > 0) process.exit(1);
