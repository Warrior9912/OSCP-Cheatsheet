# OSCP Cheat Sheet

Commands and methodology notes, organized by attack phase.
Variables used in the examples:

```bash
export IP=10.10.10.10        # target
export URL=http://$IP        # web base URL
export LHOST=10.10.14.5      # my Kali
```

## Contents

1. [Methodology (order of work)](#1-methodology-order-of-work)
2. [Raw HTTP with curl](#2-raw-http-with-curl)
3. [Fingerprinting: what's behind it](#3-fingerprinting-whats-behind-it)
4. [SPA vs MPA](#4-spa-vs-mpa)
5. [Burp Suite](#5-burp-suite)
6. [Path and file fuzzing](#6-path-and-file-fuzzing)
7. [Virtual hosts](#7-virtual-hosts)
8. [ID and parameter fuzzing](#8-id-and-parameter-fuzzing)
9. [Wordlists](#9-wordlists)
10. [Gotchas that already got me](#10-gotchas-that-already-got-me)

---

## 1. Methodology (order of work)

1. **Recon first, exploit later.** Write down everything you see (headers, paths, versions).
2. Browse the site like a normal user with Burp capturing.
3. Identify the tech stack (backend, framework, frontend) → look up CVEs for that version.
4. SPA? Read the JS: endpoints, API routes, secrets.
5. Fuzzing: paths → extensions/backups → vhosts → parameters.
6. Every new finding (path, vhost, credential) = **enumerate again** from there.

## 2. Raw HTTP with curl

```bash
curl -i $URL                          # headers + body
curl -I $URL                          # headers only (HEAD)
curl -v $URL                          # full exchange (request and response)
curl -X OPTIONS -i $URL/path          # which verbs it accepts (check the Allow header)
curl -X POST -d 'user=a&pass=b' $URL/login
curl -X POST -H 'Content-Type: application/json' -d '{"user":"a"}' $URL/api/login
curl -b 'session=abc123' $URL/panel   # send a cookie
curl -c cookies.txt -b cookies.txt ...  # save and reuse cookies
curl -H 'Host: admin.target.local' $URL  # switch vhost
curl -L $URL                          # follow redirects
curl -k https://$IP                   # ignore the certificate
curl -x http://127.0.0.1:8080 $URL    # go through Burp
```

Status codes that matter:

| Code | What it means for me |
|---|---|
| 200 | It exists and I can see it |
| 301/302 | Redirect: check where it goes (`Location`) |
| 401 | Asks for authentication |
| 403 | **Exists** but I'm not allowed → note it and come back |
| 404 | Doesn't exist (or pretends not to: compare sizes) |
| 405 | The resource exists, the **verb** doesn't → try others (`Allow`) |
| 500 | I broke it: read the error, it often leaks tech/paths |

Cookie flags: `HttpOnly` (JS can't read it → XSS can't steal it), `Secure` (HTTPS only), `SameSite` (CSRF).

## 3. Fingerprinting: what's behind it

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
| `_session_id`, `.erb` | Ruby (Rails) |

Trick: trigger an **error** (weird path, wrongly typed parameter) — the error page gives away the framework.

## 4. SPA vs MPA

- **MPA**: the server sends ready-made HTML. `Ctrl+U` = what you see.
- **SPA**: you get an almost empty HTML + a JS bundle that pulls data from an API. `Ctrl+U` ≠ DOM (Elements).
- In an SPA **the JS is the treasure map**: search Sources for `/api/`, `fetch(`, `axios`, `token`, `key`, `admin`.
- Where to fuzz: in an SPA almost any path returns the same `index.html` (200) → fuzz the **API**, not the frontend routes.

## 5. Burp Suite

| Tool | What for |
|---|---|
| Proxy → HTTP history | See everything the site does |
| Repeater (`Ctrl+R`) | Edit and resend a request by hand |
| Intruder (`Ctrl+I`) | Fuzzing/brute force on a `§x§` position |
| Decoder | Base64, URL, hex... |
| Comparer | Diff two responses |

Burp listens on 8080: run local test apps on another port.

## 6. Path and file fuzzing

```bash
# paths
ffuf -u $URL/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
gobuster dir -u $URL -w /usr/share/wordlists/dirb/common.txt

# files with extensions
ffuf -u $URL/FUZZ -w raft-medium-files.txt -e .php,.txt,.bak,.old,.zip
gobuster dir -u $URL -w common.txt -x php,txt,bak

# recursive
ffuf -u $URL/FUZZ -w list.txt -recursion -recursion-depth 2
```

Filtering noise (when everything returns 200 or the 404 is fake):

```bash
-mc 200,301,302,403      # show only these codes
-fc 404                  # hide a code
-fs 1234                 # hide by size (the "fake 404" size)
-fw 12 / -fl 5           # hide by word / line count
```

**Backups** — always try them on files you found (`index.php`, `config.php`...):
`.bak` `.old` `.orig` `.save` `.swp` `~` `.zip` `.tar.gz` `.sql` `.txt` `.copy`

```bash
ffuf -u $URL/config.phpFUZZ -w <(printf '%s\n' .bak .old .orig .save .swp '~' .txt)
```

Files I always check: `robots.txt`, `sitemap.xml`, `.git/`, `.env`, `backup/`, `/admin`.

## 7. Virtual hosts

One server (same IP) serves different sites depending on the `Host` header.

```bash
echo "$IP target.local" | sudo tee -a /etc/hosts
ffuf -u $URL -H 'Host: FUZZ.target.local' \
     -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs <default_size>
gobuster vhost -u http://target.local -w subdomains.txt --append-domain
```

First check the size of the "default" response (a made-up vhost) and filter it with `-fs`.
Every vhost found → add it to `/etc/hosts` and **enumerate from scratch**.

## 8. ID and parameter fuzzing

```bash
# IDs: copy the real FORMAT (leading zeros)
seq -w 0001 0500 > ids.txt
ffuf -u $URL/invoice?id=FUZZ -w ids.txt -fc 404

# hidden parameters (GET)
ffuf -u "$URL/page?FUZZ=1" -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -fs <size>

# POST
ffuf -u $URL/login -X POST -d 'user=admin&pass=FUZZ' \
     -H 'Content-Type: application/x-www-form-urlencoded' -w pass.txt -fc 401
```

## 9. Wordlists

| Use | Path on Kali |
|---|---|
| Paths (fast) | `/usr/share/wordlists/dirb/common.txt` |
| Paths (medium) | `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt` |
| Files | `/usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt` |
| Subdomains/vhosts | `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt` |
| Parameters | `/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt` |
| Passwords | `/usr/share/wordlists/rockyou.txt` |

## 10. Gotchas that already got me

- **405 ≠ doesn't exist.** The resource is there; change the verb and check `Allow`.
- **ID format.** If IDs look like `0042`, fuzzing `42` finds nothing → `seq -w`.
- **`Host` vs `X-Forwarded-For`.** `Host` picks *which site* you get (vhost); `X-Forwarded-For` says *who you are* (source IP, to get past IP-based filters).
- **Backups.** Always try backup extensions on the files I already know.
- **Recon against real targets**: check the program's scope first.
