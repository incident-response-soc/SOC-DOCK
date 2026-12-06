'use strict';
(() => {
  // Refuse to run inside a frame (GitHub Pages can't send X-Frame-Options).
  if (window.top !== window.self) { document.documentElement.textContent = ''; return; }

  const { extract, defang, group } = window.IOC;
  const TOOLS = window.SOC_TOOLS;

  const $ = (sel) => document.querySelector(sel);

  /* Safe element builder: text only via textContent, never innerHTML. */
  function el(tag, attrs = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of kids) if (c != null) n.append(c);
    return n;
  }

  function safeLink(url, text, extra = {}) {
    if (!/^https:\/\//i.test(url)) return null;
    return el('a', { href: url, target: '_blank', rel: 'noopener noreferrer', referrerpolicy: 'no-referrer', text, ...extra });
  }

  function buildUrl(tpl, ioc) {
    const v = ioc.value;
    const url = tpl
      .replace(/\{qq\}/g, encodeURIComponent(encodeURIComponent(v)))
      .replace(/\{q\}/g, encodeURIComponent(v))
      .replace(/\{htype\}/g, ioc.type);
    return /^https:\/\//i.test(url) ? url : null;
  }

  const TYPE_LABEL = {
    ipv4: 'IPv4', ipv6: 'IPv6', domain: 'Domain', url: 'URL', email: 'Email',
    md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', cve: 'CVE', keyword: 'Keyword',
  };
  const CAT_ORDER = ['Reputation', 'Threat intel', 'Sandbox', 'Infrastructure', 'OSINT', 'Vulnerability'];
  const TYPE_ORDER = ['url', 'domain', 'ipv4', 'ipv6', 'email', 'sha256', 'sha1', 'md5', 'cve', 'keyword'];

  /* ---------- state (memory only) ---------- */
  const state = { iocs: [], log: [], steps: new Set() };

  /* ---------- search ---------- */
  function run(text) {
    const iocs = extract(text).sort((a, b) => TYPE_ORDER.indexOf(a.type) - TYPE_ORDER.indexOf(b.type));
    state.iocs = iocs;
    renderResults(iocs);
    $('#copyAllBtn').disabled = iocs.length === 0;
    if (iocs.length) markStep(1);
  }

  function renderResults(iocs) {
    const results = $('#results');
    const summary = $('#summary');
    results.replaceChildren();
    summary.replaceChildren();
    if (!iocs.length) {
      summary.append(el('p', { class: 'muted', text: 'No indicators recognised.' }));
      return;
    }
    const counts = {};
    iocs.forEach((i) => { counts[i.type] = (counts[i.type] || 0) + 1; });
    summary.append(el('span', { class: 'muted', text: `${iocs.length} indicator${iocs.length > 1 ? 's' : ''}:` }));
    for (const t of TYPE_ORDER) if (counts[t]) summary.append(el('span', { class: `pill t-${group(t)}`, text: `${TYPE_LABEL[t]} ${counts[t]}` }));
    iocs.forEach((ioc) => results.append(renderCard(ioc)));
  }

  function renderCard(ioc) {
    const tools = TOOLS.filter((t) => t.types.includes(group(ioc.type)))
      .map((t) => ({ ...t, href: buildUrl(t.url, ioc) }))
      .filter((t) => t.href);

    const copyBtn = el('button', { type: 'button', class: 'small', title: 'Copy defanged', text: 'Copy',
      onclick: () => copy(defang(ioc.value, ioc.type), copyBtn) });

    const openAll = el('button', { type: 'button', class: 'small', text: `Open all (${tools.length})`,
      onclick: () => { tools.forEach((t) => { window.open(t.href, '_blank', 'noopener,noreferrer'); logLookup(t.name, ioc); }); } });

    const head = el('div', { class: 'ioc-head' },
      el('span', { class: `pill t-${group(ioc.type)}`, text: TYPE_LABEL[ioc.type] }),
      el('code', { class: 'ioc-val', text: ioc.value, title: ioc.value }),
      ioc.internal ? el('span', { class: 'pill internal', text: 'Internal' }) : null,
      el('span', { class: 'spacer' }),
      copyBtn,
      tools.length > 1 ? openAll : null,
    );

    const body = el('div', { class: 'ioc-body' });
    const buildTools = () => {
      const byCat = new Map(CAT_ORDER.map((c) => [c, []]));
      tools.forEach((t) => { if (!byCat.has(t.cat)) byCat.set(t.cat, []); byCat.get(t.cat).push(t); });
      for (const [cat, list] of byCat) {
        if (!list.length) continue;
        const row = el('div', { class: 'tool-row' }, el('span', { class: 'cat', text: cat }));
        list.forEach((t) => {
          const a = safeLink(t.href, t.name, { class: 'tool' });
          a.addEventListener('click', () => logLookup(t.name, ioc));
          a.addEventListener('auxclick', (e) => { if (e.button === 1) logLookup(t.name, ioc); });
          row.append(a);
        });
        body.append(row);
      }
    };

    if (ioc.internal) {
      // OPSEC: don't leak internal hostnames/IPs to third parties by default.
      openAll.disabled = true;
      body.append(el('p', { class: 'warn', text: 'Internal / private indicator. Check your SIEM, EDR or CMDB rather than public services.' }),
        el('button', { type: 'button', class: 'small', text: 'Show external lookups anyway',
          onclick: (e) => { e.target.previousSibling.remove(); e.target.remove(); openAll.disabled = false; buildTools(); } }));
    } else if (!tools.length) {
      body.append(el('p', { class: 'muted', text: 'No lookups configured for this type.' }));
    } else {
      buildTools();
    }

    return el('article', { class: 'card ioc' }, head, body);
  }

  async function copy(text, btn) {
    try {
      await navigator.clipboard.writeText(text);
      if (btn) { const t = btn.textContent; btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = t; }, 1200); }
    } catch { /* clipboard blocked; ignore */ }
  }

  /* ---------- lookup log ---------- */
  function logLookup(tool, ioc) {
    state.log.push({ time: new Date(), tool, type: ioc.type, value: ioc.value });
    markStep(2);
    renderLog();
  }

  function renderLog() {
    const ul = $('#log');
    ul.replaceChildren(...state.log.slice(-50).reverse().map((e) =>
      el('li', {},
        el('time', { text: e.time.toLocaleTimeString() }),
        el('span', { text: ` ${e.tool} → ` }),
        el('code', { text: defang(e.value, e.type) }))));
    $('#logCount').textContent = String(state.log.length);
  }

  /* ---------- workflow ---------- */
  function renderWorkflow() {
    const ol = $('#workflow');
    ol.replaceChildren(...window.SOC_WORKFLOW.map((s, i) => {
      const id = `step-${i}`;
      const cb = el('input', { type: 'checkbox', id, onchange: (e) => { e.target.checked ? state.steps.add(i) : state.steps.delete(i); } });
      return el('li', {}, cb, el('label', { for: id }, el('strong', { text: s.title }), el('span', { class: 'tip', text: s.tip })));
    }));
  }

  function markStep(i) {
    const cb = document.getElementById(`step-${i}`);
    if (cb && !cb.checked) { cb.checked = true; state.steps.add(i); }
  }

  /* ---------- export ---------- */
  // Indicator text is attacker-controlled: strip characters that could break out of Markdown code spans/tables.
  const mdSafe = (s) => String(s).replace(/[`|\r\n]/g, ' ');
  function toMarkdown() {
    const v = (id) => $(id).value.trim();
    const now = new Date();
    const lines = [
      `# Case ${mdSafe(v('#caseId')) || '(no ID)'}`,
      '',
      `- **Exported:** ${now.toISOString()}`,
      `- **Severity:** ${v('#severity')}`,
      `- **Verdict:** ${v('#verdict')}`,
      `- **Classification:** ${v('#tlp')}`,
      '',
      '## Workflow',
      ...window.SOC_WORKFLOW.map((s, i) => `- [${state.steps.has(i) ? 'x' : ' '}] ${s.title}`),
      '',
      '## Indicators (defanged)',
      '',
      '| Type | Indicator | Internal |',
      '|---|---|---|',
      ...state.iocs.map((i) => `| ${TYPE_LABEL[i.type]} | \`${mdSafe(defang(i.value, i.type))}\` | ${i.internal ? 'yes' : ''} |`),
      '',
      '## Lookups performed',
      ...(state.log.length ? state.log.map((e) => `- ${e.time.toISOString()} — ${e.tool} — \`${mdSafe(defang(e.value, e.type))}\``) : ['- none']),
      '',
      '## Notes',
      '',
      v('#notes') || '_none_',
      '',
    ];
    return lines.join('\n');
  }

  function download(name, text) {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/markdown;charset=utf-8' }));
    const a = el('a', { href: url, download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function resetCase() {
    state.iocs = []; state.log = []; state.steps.clear();
    ['#caseId', '#notes', '#q'].forEach((s) => { $(s).value = ''; });
    ['#severity', '#verdict', '#tlp'].forEach((s) => { $(s).selectedIndex = 0; });
    $('#results').replaceChildren(); $('#summary').replaceChildren();
    $('#copyAllBtn').disabled = true;
    renderWorkflow(); renderLog();
  }

  const hasWork = () => state.log.length > 0 || $('#notes').value.trim() !== '';

  /* ---------- wire up ---------- */
  $('#searchForm').addEventListener('submit', (e) => { e.preventDefault(); run($('#q').value); });
  $('#q').addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run($('#q').value); }
  });
  $('#clearBtn').addEventListener('click', () => {
    $('#q').value = ''; state.iocs = []; $('#results').replaceChildren(); $('#summary').replaceChildren();
    $('#copyAllBtn').disabled = true; $('#q').focus();
  });
  $('#copyAllBtn').addEventListener('click', (e) =>
    copy(state.iocs.map((i) => defang(i.value, i.type)).join('\n'), e.currentTarget));
  $('#exportBtn').addEventListener('click', () => {
    const id = ($('#caseId').value.trim() || 'case').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 64);
    download(`${id}-${new Date().toISOString().slice(0, 10)}.md`, toMarkdown());
  });
  $('#resetBtn').addEventListener('click', () => {
    if (!hasWork() || window.confirm('Discard the current case? Export it first if you need it.')) resetCase();
  });
  window.addEventListener('beforeunload', (e) => { if (hasWork()) { e.preventDefault(); e.returnValue = ''; } });

  $('#quickLinks').append(...window.SOC_QUICK_LINKS.map((l) => safeLink(l.url, l.name, { class: 'tool' })).filter(Boolean));
  $('#selfUrl').textContent = `${location.origin}${location.pathname}#q=%s`;

  renderWorkflow();
  renderLog();

  // Address-bar search: …/#q=<indicator>. The fragment never reaches the server.
  const readHash = () => {
    const m = location.hash.match(/^#q=(.*)$/s);
    if (!m) return;
    let q = m[1];
    try { q = decodeURIComponent(q.replace(/\+/g, ' ')); } catch { /* keep raw */ }
    $('#q').value = q;
    run(q);
    history.replaceState(null, '', location.pathname); // keep the IOC out of history
  };
  window.addEventListener('hashchange', readHash);
  readHash();
  $('#q').focus();
})();
