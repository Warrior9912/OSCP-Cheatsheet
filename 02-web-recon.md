# 2. Web recon

[← Index](README.md)

- [Fingerprinting](#fingerprinting)
- [Read the certificate](#read-the-certificate)
- [SPA vs MPA](#spa-vs-mpa)
- [Client-side secrets](#client-side-secrets)
- [Breaking input on purpose (verbose errors)](#breaking-input-on-purpose-verbose-errors)

---

## Fingerprinting

```bash
curl -I $URL                    # Server, X-Powered-By, Set-Cookie
whatweb $URL
nikto -h $URL
nuclei -u $URL
```

| Clue | Likely backend |
|---|---|
| `PHPSESSID`, `.php` | PHP |
| `ASP.NET_SessionId`, `.aspx`, `X-AspNet-Version`, `__VIEWSTATE` | ASP.NET |
| `JSESSIONID`, `.jsp`, `.do`, Tomcat error page | Java |
| `X-Powered-By: Express`, `connect.sid` | Node.js |
| `csrftoken` + `sessionid`, yellow debug page | Python (Django) |
| `Server: Werkzeug` | Python (Flask) |
| `_session_id`, `.erb` | Ruby (Rails) |

- Trigger an **error** (weird path, wrongly typed parameter): the error page gives away the framework.
- An exact version in `Server` → [public exploits](05-web-exploitation.md#public-exploits-for-known-versions).
- Always read the page source (`Ctrl+U`): developer comments leak params, paths, credentials, **names** (users) and **domains** (vhosts).

## Read the certificate

HTTPS? The certificate names hosts and the organisation (base domain → vhost fuzzing):

```bash
openssl s_client -connect $IP:443 </dev/null 2>/dev/null | openssl x509 -noout -subject -ext subjectAltName
```

- Self-signed cert → internal/test box. Remember `-k` in `curl`/`ffuf`.
- Only 443 open → don't waste time on `http://`.
- Both 80 and 443 open → they can be **different sites**.

## SPA vs MPA

- **MPA**: the server sends ready-made HTML. `Ctrl+U` = what you see.
- **SPA**: you get an almost empty HTML + a JS bundle that pulls data from an API. `Ctrl+U` ≠ DOM (Elements).
- In an SPA **the JS is the treasure map**: search Sources for `/api/`, `fetch(`, `axios`, `token`, `key`, `admin`.
- Where to fuzz: in an SPA almost any path returns the same `index.html` (200) → fuzz the **API**, not the frontend routes.

## Client-side secrets

Everything the browser downloads, I can read.

**HTML** (`Ctrl+U`, not Inspect: Inspect shows the live DOM):

- comments
- `type="hidden"` inputs: they are parameters **I** send, so I can change them (`debug=0` → `1`, `role=user` → `admin`)
- `data-*` attributes
- inline state (`window.__STATE__`)

Route map in one line:

```bash
curl -s $URL | grep -oE '(href|src|action)="[^"]+"' | sort -u
curl -s $URL | html2text            # readable text (or: lynx -dump)
```

**JS bundles:** beautify, then grep.

```bash
pipx install jsbeautifier && js-beautify app.js > app.pretty.js   # or DevTools Sources → {}
grep -oE '"/[a-zA-Z0-9_/.-]+"' app.pretty.js | sort -u            # literal routes
grep -iE 'api|token|key|secret|admin|fetch\(' app.pretty.js
echo -n 'c2VjcmV0' | base64 -d                                    # base64 = encoding, not encryption
```

Watch concatenation: `A + "/status"` is **one** URL, built from the value of `A`.

**Source maps:** last line of the bundle `//# sourceMappingURL=app.js.map` → same folder, same name + `.map`.
It holds the original source, comments included. `webpack://` paths = webpack bundle.

```bash
curl -s $URL/static/app.js.map | jq -r '.sourcesContent[]'
```

Key prefixes worth knowing (verify only inside scope; an obvious key can be a decoy):

| Prefix | Service |
|---|---|
| `ghp_`, `github_pat_` | GitHub token |
| `AKIA` | AWS access key |
| `AIza` | Google API key |
| `sk_live_` | Stripe (real money) |
| `xoxb-`, `xoxp-` | Slack |

## Breaking input on purpose (verbose errors)

Feed every parameter something it does **not** expect and read the whole answer.
A `500` with a stack trace = debug mode left on.

```bash
# expected a number? give it text, a quote, nothing, an array
curl -si "$URL/item?id=1"          # baseline
curl -si "$URL/item?id=abc"
curl -si "$URL/item?id='"
curl -si "$URL/item?id="
curl -si "$URL/item?id[]=1"
curl -si "$URL/item"               # parameter missing
curl -si -X PUT "$URL/item"        # unexpected method
curl -si -X POST "$URL/api" -H 'Content-Type: application/json' -d '{"id":'   # broken JSON
```

A debug switch may also be a parameter (`debug=1`, `test=true`), a hidden form input, a cookie or a header.

What to grab from the trace / debug output:

- **Paths** (`/var/www/app/routes.py`) → real webroot, file names for LFI later.
- **Included files** (`require 'inc/db.php'`) → request them, then look for their [backups](03-web-fuzzing.md#backups).
- **The query** (`SELECT ... WHERE id = '...'`) → your input lands in SQL = SQL injection candidate.
- **Environment variables / config** (`APP_TOKEN`, `DB_PASS`, internal URLs) → loot, reuse it.
- **Framework + version** (`Werkzeug`, Django, Laravel, Spring) → public exploits. `Werkzeug` debug → check `/console`.
