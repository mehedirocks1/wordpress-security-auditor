# wordpress-security-auditor

A **passive** security audit for WordPress sites **you own** (or are
explicitly authorized to test), with an A–F grade and concrete fixes.
**Python 3.9+ standard library only** — no dependencies.

By **Mehedi Hasan** · MIT License

> ⚠️ **Authorized use only.** Only run this against sites you own or have
> explicit written permission to assess. The CLI refuses to run without
> the `--authorized` flag. Every check is a plain, unauthenticated `GET`
> request — no login attempts, no brute force, no POSTs, no exploitation.

## Checks

| Check | Points | What it looks for |
|-------|--------|-------------------|
| HTTPS | 15 | Site served over TLS |
| Security headers | 20 | HSTS, CSP, X-Content-Type-Options, X-Frame-Options (or CSP `frame-ancestors`), Referrer-Policy |
| Version exposure | 15 | Generator meta tag version, public `/readme.html` |
| XML-RPC | 15 | Whether `/xmlrpc.php` responds |
| Directory listing | 15 | `Index of` page under `/wp-content/uploads/` |
| User enumeration | 20 | Whether `/wp-json/wp/v2/users` publicly lists authors (count only — **usernames are never printed or stored**) |

## Usage

```bash
python3 wordpress_security_auditor.py https://your-wordpress-site.example --authorized
python3 wordpress_security_auditor.py https://your-wordpress-site.example --authorized --json
```

## Example output

```
WordPress passive security audit for https://example.com  (homepage HTTP 200)
==============================================================================
[PASS] HTTPS                  15/15  Site is served over HTTPS.
[WARN] Security headers       12/20  Present: HSTS, ... Missing: CSP, Referrer-Policy.
[WARN] Version exposure        5/15  Generator meta tag reveals WordPress 6.7.1. ...
[PASS] XML-RPC                15/15  /xmlrpc.php does not appear to be reachable.
[PASS] Directory listing      15/15  No directory listing detected ...
[WARN] User enumeration        5/20  REST endpoint ... publicly lists 2 author account(s) ...
------------------------------------------------------------------------------
Score: 67/100   Grade: C
```

Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below. Exit code `0` for A/B,
`1` for lower grades, `2` if `--authorized` is missing or the site is
unreachable.

## Tests

```bash
python3 -m unittest -v
```

## License

MIT — see [LICENSE](LICENSE).
