'use strict';
/* Indicator extraction — pure functions, no DOM, no network. */
(function (root) {
  const MAX_INPUT = 200000;

  // Filename extensions that look like TLDs; avoids "invoice.pdf" being treated as a domain.
  const FILE_EXT = new Set(('exe dll sys scr bat cmd ps1 psm1 vbs vbe js jse wsf hta lnk msi jar py sh pdf doc docx docm ' +
    'xls xlsx xlsm ppt pptx rtf txt csv log json xml html htm php asp aspx png jpg jpeg gif bmp svg iso img vhd ' +
    'zip rar 7z gz tar cab tmp dat ini cfg conf eml msg one bin elf so dylib apk mov mp4 mp3 wav').split(' '));

  const INTERNAL_SUFFIX = ['.local', '.internal', '.corp', '.lan', '.home.arpa', '.localdomain', '.intranet', '.ad'];

  const RE = {
    url: /\b(?:https?|ftp):\/\/[^\s"'<>`]+/gi,
    email: /\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.){1,10}[a-z]{2,24}\b/gi,
    cve: /\bCVE-\d{4}-\d{4,7}\b/gi,
    sha256: /\b[a-f0-9]{64}\b/gi,
    sha1: /\b[a-f0-9]{40}\b/gi,
    md5: /\b[a-f0-9]{32}\b/gi,
    ipv4: /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/g,
    ipv6: /(?<![0-9a-z:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-z:])/gi,
    domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,10}[a-z]{2,24}\b/gi,
  };

  function refang(s) {
    return String(s)
      .replace(/h[xX]{2}p(s?):\/\//gi, (m, sec) => 'http' + sec.toLowerCase() + '://')
      .replace(/\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))\s?/gi, '.')
      .replace(/\[:\]|\[:\/\/\]/g, (m) => (m === '[:]' ? ':' : '://'))
      .replace(/\[@\]|\[at\]|\(at\)/gi, '@');
  }

  function defang(value, type) {
    let v = String(value);
    if (type === 'url') v = v.replace(/^http/i, 'hxxp').replace(/^ftp/i, 'fxp');
    if (type === 'url' || type === 'domain' || type === 'email' || type === 'ipv4') v = v.replace(/\./g, '[.]');
    if (type === 'email') v = v.replace('@', '[@]');
    if (type === 'ipv6') v = v.replace(/:/g, '[:]');
    return v;
  }

  function isIPv4(s) { RE.ipv4.lastIndex = 0; const m = s.match(RE.ipv4); return !!m && m[0] === s; }

  function isIPv6(s) {
    const groups = s.split(':').filter(Boolean).length;
    if (groups < 3 && !/::/.test(s)) return false;
    if (groups < 2) return false;
    if (!/::/.test(s) && s.split(':').length !== 8) return false;
    try { new URL('http://[' + s + ']/'); return true; } catch { return false; }
  }

  function isPrivateIPv4(ip) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || a >= 224 ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
  }

  function isPrivateIPv6(ip) {
    const s = ip.toLowerCase();
    return s === '::1' || s === '::' || /^fe[89ab]/.test(s) || /^f[cd]/.test(s) || /^ff/.test(s);
  }

  function isInternalDomain(d) {
    return d === 'localhost' || INTERNAL_SUFFIX.some((sfx) => d.endsWith(sfx));
  }

  function validDomain(d) {
    const tld = d.slice(d.lastIndexOf('.') + 1);
    return d.length <= 253 && !FILE_EXT.has(tld);
  }

  function hostOf(u) {
    try { return new URL(u).hostname; } catch { return ''; }
  }

  /**
   * Pull every indicator out of free text.
   * Returns [{type, value, internal}] with type in
   * url | email | domain | ipv4 | ipv6 | md5 | sha1 | sha256 | cve | keyword
   */
  function extract(input) {
    const original = String(input || '').slice(0, MAX_INPUT);
    let text = refang(original);
    const out = new Map();

    const add = (type, value) => {
      const key = type + '|' + value;
      if (out.has(key)) return;
      let internal = false;
      if (type === 'ipv4') internal = isPrivateIPv4(value);
      else if (type === 'ipv6') internal = isPrivateIPv6(value);
      else if (type === 'domain' || type === 'email' || type === 'url') {
        const host = type === 'email' ? value.split('@')[1] : type === 'url' ? hostOf(value) : value;
        internal = !!host && (isInternalDomain(host) ||
          (isIPv4(host) && isPrivateIPv4(host)) || (host.includes(':') && isPrivateIPv6(host)));
      }
      out.set(key, { type, value, internal });
    };

    const addHost = (h) => {
      if (!h) return;
      h = h.toLowerCase().replace(/^\[|\]$/g, '');
      if (isIPv4(h)) add('ipv4', h);
      else if (h.includes(':')) { if (isIPv6(h)) add('ipv6', h); }
      else if (/\./.test(h) && validDomain(h)) add('domain', h);
    };

    // Each pass removes what it matched so later, looser patterns don't re-match it.
    const take = (re, fn) => { re.lastIndex = 0; text = text.replace(re, (m) => (fn(m) === false ? m : ' ')); };

    take(RE.url, (m) => {
      const u = m.replace(/[.,;:!?'")\]}>]+$/, '');
      add('url', u);
      addHost(hostOf(u));
    });
    take(RE.email, (m) => { const e = m.toLowerCase(); add('email', e); addHost(e.split('@')[1]); });
    take(RE.cve, (m) => add('cve', m.toUpperCase()));
    take(RE.sha256, (m) => add('sha256', m.toLowerCase()));
    take(RE.sha1, (m) => add('sha1', m.toLowerCase()));
    take(RE.md5, (m) => add('md5', m.toLowerCase()));
    take(RE.ipv4, (m) => add('ipv4', m));
    take(RE.ipv6, (m) => (isIPv6(m) ? add('ipv6', m.toLowerCase()) : false));
    take(RE.domain, (m) => {
      const d = m.toLowerCase();
      if (!validDomain(d)) return false;
      add('domain', d);
    });

    // Nothing recognised: treat a short single-line input as a keyword (malware family, actor, tool).
    if (out.size === 0) {
      const kw = original.trim();
      if (kw && kw.length <= 120 && !/\n/.test(kw)) add('keyword', kw);
    }
    return [...out.values()];
  }

  const GROUP = { ipv4: 'ip', ipv6: 'ip', md5: 'hash', sha1: 'hash', sha256: 'hash' };
  const group = (type) => GROUP[type] || type;

  root.IOC = Object.freeze({ extract, refang, defang, group });
})(typeof window !== 'undefined' ? window : globalThis);
