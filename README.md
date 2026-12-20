# HattarySec

HattarySec is a static cybersecurity knowledge base containing practical learning material, topic guides, learning paths, command examples, safe lab references, and a glossary.

**Live website:** https://hattarysec.com/

## Contents

- `index.html` — homepage
- `topics/` — cybersecurity topic guides
- `learning-paths/` — structured learning paths
- `commands/` and `commands.json` — browser-side command builder and its catalog
- `labs/` — references to intentionally vulnerable applications and training platforms
- `resources/` — external standards and references
- `glossary/` — security terminology
- `assets/` — styles, scripts, and favicon
- `search-index.json` — local search index
- `.htaccess` — Apache configuration used by the cPanel deployment

## Architecture

This repository contains the static website files exported from the cPanel hosting directory. It does not include an application server, database, package manager dependencies, or build pipeline.

The command builder runs in the visitor's browser. It formats command examples; it does not execute scans or send a target to a HattarySec backend.

## Local preview

From the repository root, start any static HTTP server. For example, with Python:

```bash
python3 -m http.server 8000
```

Then open <http://localhost:8000/>.

Some Apache-specific behavior in `.htaccess` (security headers, error document, cache directives, and directory index settings) will not be applied by Python's development server or GitHub Pages.

## cPanel deployment

Upload the repository contents to the document root configured for `hattarysec.com` (for example, `public_html/`), preserving the directory structure. Keep `.htaccess` in the document root when using Apache.

Before replacing a live site, keep a backup of the current document root and verify the domain's document-root mapping in cPanel.

## GitHub Pages

The site uses root-relative paths such as `/assets/site.css` and `/topics/`. It is therefore suited to deployment at a custom domain/root path. GitHub Pages does not process `.htaccess`; equivalent security headers and cache policies must be configured at the hosting/CDN layer if required.

## Security and authorized use

The material is intended for education and authorized security testing. Only test systems you own or have explicit permission to assess. Use isolated labs or approved environments, and review scope, rate limits, and expected impact before running commands.

## License

No license is specified in this repository. Unless a license is added, the default copyright rules apply; do not assume the content is available for reuse or redistribution.
