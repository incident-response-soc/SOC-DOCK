# SOC Desk

A simple, free web page for SOC analysts. Paste in an alert, log or email header and SOC Desk finds every indicator in it. Each indicator gets one-click lookups across threat-intel, reputation, sandbox and vulnerability sites.

**Live site:** https://incident-response-soc.github.io/SOC-DOCK/

## Features

- **One search, many lookups.** Paste one indicator or a whole block of text.
- **Finds:** IPs (v4 and v6), domains, URLs, emails, MD5/SHA-1/SHA-256 hashes, CVEs and keywords.
- **Refangs automatically.** `hxxps://evil[.]com` works.
- **Flags internal indicators.** Private IPs and `.local`/`.corp` names are hidden from public lookups.
- **Copies defanged indicators,** safe to paste into tickets and chat.
- **Case panel:** ticket ID, severity, verdict, TLP, workflow checklist and notes.
- **Lookup log and Markdown export,** ready to attach to your ticket.

## How to use

1. Paste indicators or text into the box, then click **Analyze** (or press Ctrl+Enter).
2. Click a tool on any card, or **Open all** (allow pop-ups the first time).
3. Fill in the case details and notes as you go.
4. Click **Export case (.md)** and attach the file to your ticket.

**Tip:** add a browser search engine with the URL `https://YOUR-USERNAME.github.io/soc-desk/#q=%s` to search straight from the address bar.

## Files

| File | Purpose |
|---|---|
| `index.html` | Page layout and security settings |
| `style.css` | Look and colours |
| `tools.js` | **The lookup tools, quick links and workflow steps. Edit this file to customise.** |
| `ioc.js` | Finds and classifies indicators |
| `app.js` | Builds the cards, logging and export |

## Security and privacy

- **No API keys, no backend, no tracking.** It's a static page only. Though can be added if utilized on your own
- **Nothing leaves your browser** until you click a lookup.
- **Case data stays in memory** and is erased when you close the tab. Export it first.
- **Strict Content Security Policy:** no outside scripts and no background requests.
- **Public sandboxes publish what you upload.** Look up the hash first, and never upload company files without approval.

## Disclaimer

SOC Desk is provided "as is", without warranty of any kind, for informational and educational purposes only.

- **No affiliation.** This project is not affiliated with, endorsed by, or sponsored by any of the services linked. All product names and trademarks belong to their respective owners.
- **Third-party sites.** Lookups open external websites that are not controlled by this project. Their accuracy, availability, content and terms of use are their own. You are responsible for complying with each service's terms, including any limits on commercial use.
- **No guarantee of accuracy.** Indicator detection may miss items or misidentify them. Always verify findings before acting on them.
- **Your data, your responsibility.** Do not submit confidential, personal or regulated data to third-party services without proper authorisation. Follow your organisation's policies.
- **Lawful use only.** Use this tool only for legitimate security work on systems and data you are authorised to investigate.
- **No liability.** The author is not liable for any damages, losses or consequences arising from the use of this tool or the linked services.

## License

MIT. See [LICENSE].
