'use strict';
/*
 * Lookup catalogue. Edit freely: add, remove or reorder tools here.
 *  types: ip | domain | url | hash | email | cve | keyword
 *  url placeholders:
 *    {q}     the indicator, URL-encoded
 *    {qq}    the indicator, URL-encoded twice (VirusTotal URL search needs this)
 *    {htype} md5 | sha1 | sha256 (for hash tools that need the algorithm)
 *  Only https:// links are ever rendered.
 */
window.SOC_TOOLS = Object.freeze([
  // ---------- IP ----------
  { name: 'VirusTotal',      cat: 'Reputation',     types: ['ip'], url: 'https://www.virustotal.com/gui/ip-address/{q}' },
  { name: 'AbuseIPDB',       cat: 'Reputation',     types: ['ip'], url: 'https://www.abuseipdb.com/check/{q}' },
  { name: 'GreyNoise',       cat: 'Reputation',     types: ['ip'], url: 'https://viz.greynoise.io/ip/{q}' },
  { name: 'AlienVault OTX',  cat: 'Threat intel',   types: ['ip'], url: 'https://otx.alienvault.com/indicator/ip/{q}' },
  { name: 'Cisco Talos',     cat: 'Reputation',     types: ['ip', 'domain'], url: 'https://talosintelligence.com/reputation_center/lookup?search={q}' },
  { name: 'IBM X-Force',     cat: 'Threat intel',   types: ['ip'], url: 'https://exchange.xforce.ibmcloud.com/ip/{q}' },
  { name: 'Shodan',          cat: 'Infrastructure', types: ['ip'], url: 'https://www.shodan.io/host/{q}' },
  { name: 'Censys',          cat: 'Infrastructure', types: ['ip'], url: 'https://search.censys.io/hosts/{q}' },
  { name: 'IPinfo',          cat: 'Infrastructure', types: ['ip'], url: 'https://ipinfo.io/{q}' },
  { name: 'Spur (VPN/proxy)',cat: 'Infrastructure', types: ['ip'], url: 'https://spur.us/context/{q}' },
  { name: 'HE BGP',          cat: 'Infrastructure', types: ['ip'], url: 'https://bgp.he.net/ip/{q}' },
  { name: 'urlscan.io',      cat: 'Threat intel',   types: ['ip'], url: 'https://urlscan.io/ip/{q}' },

  // ---------- Domain ----------
  { name: 'VirusTotal',      cat: 'Reputation',     types: ['domain'], url: 'https://www.virustotal.com/gui/domain/{q}' },
  { name: 'AlienVault OTX',  cat: 'Threat intel',   types: ['domain'], url: 'https://otx.alienvault.com/indicator/domain/{q}' },
  { name: 'IBM X-Force',     cat: 'Threat intel',   types: ['domain', 'url'], url: 'https://exchange.xforce.ibmcloud.com/url/{q}' },
  { name: 'urlscan.io',      cat: 'Threat intel',   types: ['domain'], url: 'https://urlscan.io/domain/{q}' },
  { name: 'URLVoid',         cat: 'Reputation',     types: ['domain'], url: 'https://www.urlvoid.com/scan/{q}/' },
  { name: 'Google Safe Browsing', cat: 'Reputation', types: ['domain', 'url'], url: 'https://transparencyreport.google.com/safe-browsing/search?url={q}' },
  { name: 'crt.sh (certs)',  cat: 'Infrastructure', types: ['domain'], url: 'https://crt.sh/?q={q}' },
  { name: 'SecurityTrails',  cat: 'Infrastructure', types: ['domain'], url: 'https://securitytrails.com/domain/{q}/dns' },
  { name: 'DomainTools Whois', cat: 'Infrastructure', types: ['domain'], url: 'https://whois.domaintools.com/{q}' },
  { name: 'Shodan',          cat: 'Infrastructure', types: ['domain'], url: 'https://www.shodan.io/search?query=hostname%3A{q}' },
  { name: 'Wayback Machine', cat: 'Infrastructure', types: ['domain', 'url'], url: 'https://web.archive.org/web/*/{q}' },

  // ---------- URL ----------
  { name: 'VirusTotal',      cat: 'Reputation',     types: ['url'], url: 'https://www.virustotal.com/gui/search/{qq}' },
  { name: 'AlienVault OTX',  cat: 'Threat intel',   types: ['url'], url: 'https://otx.alienvault.com/indicator/url/{q}' },

  // ---------- abuse.ch & multi-type ----------
  { name: 'URLhaus',         cat: 'Threat intel',   types: ['domain', 'url', 'ip'], url: 'https://urlhaus.abuse.ch/browse.php?search={q}' },
  { name: 'ThreatFox',       cat: 'Threat intel',   types: ['ip', 'domain', 'url', 'hash'], url: 'https://threatfox.abuse.ch/browse.php?search=ioc%3A{q}' },
  { name: 'Kaspersky OpenTIP', cat: 'Reputation',   types: ['ip', 'domain', 'url', 'hash'], url: 'https://opentip.kaspersky.com/{q}/' },

  // ---------- Hash ----------
  { name: 'VirusTotal',      cat: 'Reputation',     types: ['hash'], url: 'https://www.virustotal.com/gui/file/{q}' },
  { name: 'MalwareBazaar',   cat: 'Threat intel',   types: ['hash'], url: 'https://bazaar.abuse.ch/browse.php?search={htype}%3A{q}' },
  { name: 'AlienVault OTX',  cat: 'Threat intel',   types: ['hash'], url: 'https://otx.alienvault.com/indicator/file/{q}' },
  { name: 'IBM X-Force',     cat: 'Threat intel',   types: ['hash'], url: 'https://exchange.xforce.ibmcloud.com/malware/{q}' },
  { name: 'Hybrid Analysis', cat: 'Sandbox',        types: ['hash'], url: 'https://www.hybrid-analysis.com/search?query={q}' },
  { name: 'Triage',          cat: 'Sandbox',        types: ['hash'], url: 'https://tria.ge/s?q={q}' },
  { name: 'Joe Sandbox',     cat: 'Sandbox',        types: ['hash'], url: 'https://www.joesandbox.com/search?q={q}' },
  { name: 'ANY.RUN',         cat: 'Sandbox',        types: ['hash'], url: 'https://app.any.run/submissions/#filehash:{q}' },
  { name: 'Filescan.io',     cat: 'Sandbox',        types: ['hash'], url: 'https://www.filescan.io/search-result?query={q}' },

  // ---------- Email ----------
  { name: 'Epieos',          cat: 'OSINT',          types: ['email'], url: 'https://epieos.com/?q={q}&t=email' },
  { name: 'Google (exact)',  cat: 'OSINT',          types: ['email'], url: 'https://www.google.com/search?q=%22{q}%22' },

  // ---------- CVE ----------
  { name: 'NVD',             cat: 'Vulnerability',  types: ['cve'], url: 'https://nvd.nist.gov/vuln/detail/{q}' },
  { name: 'CVE.org',         cat: 'Vulnerability',  types: ['cve'], url: 'https://www.cve.org/CVERecord?id={q}' },
  { name: 'CISA KEV',        cat: 'Vulnerability',  types: ['cve'], url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={q}' },
  { name: 'EPSS score',      cat: 'Vulnerability',  types: ['cve'], url: 'https://api.first.org/data/v1/epss?cve={q}' },
  { name: 'GitHub Advisories', cat: 'Vulnerability', types: ['cve'], url: 'https://github.com/advisories?query={q}' },
  { name: 'Vulners',         cat: 'Vulnerability',  types: ['cve'], url: 'https://vulners.com/cve/{q}' },

  // ---------- Keyword (malware family, actor, tool name…) ----------
  { name: 'Google',          cat: 'OSINT',          types: ['keyword'], url: 'https://www.google.com/search?q={q}' },
  { name: 'MITRE ATT&CK',    cat: 'OSINT',          types: ['keyword'], url: 'https://www.google.com/search?q=site%3Aattack.mitre.org+{q}' },
  { name: 'Malpedia',        cat: 'OSINT',          types: ['keyword'], url: 'https://www.google.com/search?q=site%3Amalpedia.caad.fkie.fraunhofer.de+{q}' },
  { name: 'MalwareBazaar signature', cat: 'Threat intel', types: ['keyword'], url: 'https://bazaar.abuse.ch/browse.php?search=signature%3A{q}' },
  { name: 'ThreatFox tag',   cat: 'Threat intel',   types: ['keyword'], url: 'https://threatfox.abuse.ch/browse.php?search=tag%3A{q}' },
]);

/* Tools you open directly (uploads, utilities) — no indicator passed. */
window.SOC_QUICK_LINKS = Object.freeze([
  { name: 'VirusTotal upload', url: 'https://www.virustotal.com/gui/home/upload' },
  { name: 'ANY.RUN',           url: 'https://app.any.run/' },
  { name: 'Hybrid Analysis',   url: 'https://www.hybrid-analysis.com/' },
  { name: 'Triage',            url: 'https://tria.ge/' },
  { name: 'Joe Sandbox',       url: 'https://www.joesandbox.com/' },
  { name: 'CAPE Sandbox',      url: 'https://capesandbox.com/' },
  { name: 'Filescan.io',       url: 'https://www.filescan.io/' },
  { name: 'urlscan.io (scan URL)', url: 'https://urlscan.io/' },
  { name: 'CyberChef',         url: 'https://gchq.github.io/CyberChef/' },
  { name: 'Email header analyzer (Google)', url: 'https://toolbox.googleapps.com/apps/messageheader/' },
  { name: 'MXToolbox',         url: 'https://mxtoolbox.com/' },
  { name: 'Have I Been Pwned', url: 'https://haveibeenpwned.com/' },
  { name: 'MITRE ATT&CK',      url: 'https://attack.mitre.org/' },
  { name: 'CISA KEV catalog',  url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog' },
  { name: 'PhishTool',       url: 'https://www.phishtool.com/' },
  { name: 'Talos Intelligence', url: 'https://talosintelligence.com/' },
  { name: 'LOLBAS (living-off-the-land binaries)', url: 'https://lolbas-project.github.io/' },
  { name: 'Explain Shell',   url: 'https://explainshell.com/' },
]);

/* Default SOC playbook shown in the sidebar. */
window.SOC_WORKFLOW = Object.freeze([
  { title: 'Triage the alert', tip: 'Confirm it is real, identify the affected host/user, set severity and TLP.' },
  { title: 'Extract indicators', tip: 'Paste the alert, log lines or email headers into the search box.' },
  { title: 'Enrich', tip: 'Run reputation and threat-intel lookups for each indicator.' },
  { title: 'Analyze', tip: 'Check sandbox reports for hashes; pivot on certs, passive DNS and hosting.' },
  { title: 'Scope internally', tip: 'Search SIEM/EDR for the same IOCs across other hosts and users.' },
  { title: 'Contain & respond', tip: 'Block IOCs, isolate hosts, reset credentials, purge emails as needed.' },
  { title: 'Document & close', tip: 'Set the verdict, write findings, export the case and attach it to the ticket.' },
]);
