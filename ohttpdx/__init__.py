# OHttpdX — Web-Server Configuration Auditor
# Audits Apache, nginx and Caddy server configuration off disk (read-only):
# offline parsers build a configuration tree (Apache sections / Include globs,
# nginx token stream + includes/inheritance, Caddy global/sites/snippets/import),
# auto-discovered under a root with chroot-style rebasing, then rules covering
# TLS, directory listing, information disclosure, proxy, WebDAV, auth and
# CGI/PHP. Findings map to CWE + OWASP Top 10 with file:line evidence, a score
# and grade, and TXT / MD / JSON / CSV / SARIF export. Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
