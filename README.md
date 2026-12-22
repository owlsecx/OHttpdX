<h1 align="center">🦉 OHttpdX</h1>

<p align="center"><b>Web-Server Configuration Auditor</b><br/>
Apache · nginx · Caddy · TLS · listing · disclosure · proxy · WebDAV · auth · CGI/PHP · CWE · OWASP · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHttpdX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit server configurations only on hosts you own or are permitted to assess. OHttpdX is read-only and never connects to a running server. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OHttpdX audits **Apache**, **nginx** and **Caddy** server configuration **off
disk**. Offline, read-only parsers build a configuration tree — Apache
(sections, `Include` globs, `ServerRoot`), nginx (token stream, `include`,
inheritance) and Caddy (global, sites, snippets, `import`) — auto-discovered
under a root with chroot-style rebasing. A catalogue of rules then covers TLS,
directory **listing**, information **disclosure**, **proxy**, **WebDAV**,
**auth** and **CGI/PHP** exposure. Findings map to **CWE** and **OWASP Top 10
(2021)** with severity, **file:line** evidence and remediation, carry a score
and grade, and export to TXT, Markdown, JSON, CSV and SARIF with CI gating.

## 💭 Why I built this

The web server is the front door, and the risky bits hide in config directives
you rarely re-read: `autoindex on`, `ServerTokens Full`, `AllowOverride All`,
`dav_methods PUT`, a stray `SSLProtocol all`. Each of Apache, nginx and Caddy
has its own syntax, includes and inheritance, so eyeballing them is error-prone.
I wanted one offline tool that parses all three the way the servers do, knows
the full checklist, maps each gap to CWE/OWASP with the exact file and line, and
emits SARIF for CI — without ever touching a live server.

## ✨ Features

- **Parsers** — Apache (sections, `Include` globs, `ServerRoot`), nginx (token stream, `include`, inheritance), Caddy (global, sites, snippets, `import`)
- **Discovery** — auto-discover configs under a root with chroot-style rebasing
- **Rules** — TLS, directory listing, info disclosure, proxy, WebDAV, auth, CGI/PHP
- **Mapping** — CWE + OWASP Top 10 (2021), severity, file:line evidence, remediation
- **Score & grade**, CI gating (`--min-severity` / `--fail-on`), `--demo` self-test
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OHttpdX.git
cd OHttpdX
pip install .          # installs the `OHttpdX` command
# or: python3 -m ohttpdx
```

## 🚀 Usage

```bash
OHttpdX                                       # interactive menu
OHttpdX --scan                                # discover & audit under /
OHttpdX --scan --root /mnt/image              # audit a mounted image / rootfs
OHttpdX --apache /etc/apache2/apache2.conf    # audit one Apache tree
OHttpdX --nginx nginx.conf --min-severity medium
OHttpdX --caddy Caddyfile --format md -o report.md
OHttpdX --scan --sarif out.sarif --fail-on high        # CI gate
OHttpdX --list-rules | --rule HTX-029 | --demo
```

Exit codes: `0` ok · `1` error / nothing to audit · `2` `--fail-on` reached · `3` demo failed.

## 🗂️ Project layout

A Python package (`ohttpdx/`): `colour_design_system`, `ui_primitives`,
`identity_constants`, `config`, `finding_model`, `rule_registry`,
`config_tree_model`, the parsers (`apache_parser`, `nginx_parser`,
`caddy_parser`), `discovery`, `shared_analysis`, the analyzers
(`apache_analyzer`, `nginx_analyzer`, `caddy_analyzer`), `audit_engine`,
`rendering`, `exports`, `demo_selftest`, `interactive_modules`, `menu`,
`cli_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHttpdX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
