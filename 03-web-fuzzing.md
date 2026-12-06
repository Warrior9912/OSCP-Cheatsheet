# 3. Web fuzzing

[← Index](README.md)

- [Paths and files](#paths-and-files)
- [Filtering noise](#filtering-noise)
- [Backups](#backups)
- [APIs and robots.txt](#apis-and-robotstxt)
- [Virtual hosts](#virtual-hosts)
- [/etc/hosts](#etchosts)
- [IDs](#ids)
- [Hidden parameters](#hidden-parameters)

Which list for what: see [Wordlists](01-toolbox.md#wordlists).

---

## Paths and files

```bash
# paths
ffuf -u $URL/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
gobuster dir -u $URL -w /usr/share/wordlists/dirb/common.txt

# files with extensions
ffuf -u $URL/FUZZ -w raft-medium-files.txt -e .php,.txt,.bak,.old,.zip
gobuster dir -u $URL -w common.txt -x php,txt,bak

# recursive
ffuf -u $URL/FUZZ -w list.txt -recursion -recursion-depth 2
# -recursion only digs into hits that REDIRECT to "path/" (301). Server answers 200 with no slash? add:
ffuf -u $URL/FUZZ -w list.txt -recursion -recursion-depth 3 -recursion-strategy greedy
```

- If one wordlist finds nothing, **switch lists** (`common.txt`, `raft-*`, `directory-list-2.3-medium.txt`). None has every word.
- A folder that answers **403** exists → fuzz **inside** it (`$URL/dir/FUZZ`) and ask for [leftover files](04-source-leaks.md) directly.
- Files I always check: `robots.txt`, `sitemap.xml`, `.git/HEAD`, `.env`, `.DS_Store`, `backup/`, `/admin`.

## Filtering noise

When everything returns 200 or the 404 is fake:

```bash
-mc 200,301,302,403      # show only these codes
-mc all                  # show every code (default matcher hides 400, 404, 429...)
-fc 404                  # hide a code
-fs 1234                 # hide by size (the "fake 404" size)
-fw 12 / -fl 5           # hide by word / line count
```

Several filters = hidden if it matches **any** of them.

## Backups

Always try them on files you already found (`index.php`, `config.php`...).
Signal: a `.php` that answers **200 with an empty body** runs but prints nothing (config / DB connection) → hunt for its copy.
A copy that no longer ends in `.php` is **served as text**: you get the source, credentials included.

Two steps, never mixed: first `/FUZZ` with a files list (what exists?), then `/known.phpFUZZ` with a short suffix list (does it have a copy?).

```bash
printf '%s\n' '~' .bak .old .orig .save .swp .txt .1 .zip .tar.gz .sql .copy > suffixes.txt
ffuf -u $URL/config.phpFUZZ -w suffixes.txt -fw <soft404_words>
```

`printf` items are separated by **spaces only**: a comma becomes part of the word.

Leftovers from **editors** (someone edited the file on the server):

| Editor | Leftover of `config.php` |
|---|---|
| emacs, gedit (vim with `backup` on) | `config.php~` |
| nano (killed / crashed) | `config.php.save` |
| vim swap (file open / crashed) | `.config.php.swp`: dot **in front**, `FUZZ` at the end can't find it |

```bash
curl -s -o x.swp $URL/inc/.config.php.swp && strings x.swp   # or: vim -r x.swp
```

## APIs and robots.txt

- The API root (`/api`) usually says nothing → fuzz **inside** (`/api/FUZZ`).
- API gives a real 404 while the rest of the site has a soft 404? Switch filters per zone: `-mc all -fc 404`.
- `robots.txt` `Disallow:` = "please don't look here" → look there (but it can be a decoy).

## Virtual hosts

One server (same IP) serves different sites depending on the `Host` header.

```bash
ffuf -u $URL -H 'Host: FUZZ.target.local' \
     -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs <default_size>
gobuster vhost -u http://target.local -w subdomains.txt --append-domain
```

- First check the size of the "default" response (a made-up vhost) and filter it with `-fs`.
- Often that default is a **302 redirect to the main domain** (`Location:`), same size every time. Know *what* you filter, not just the number.
- In `-u` put an address my box can reach (IP or a name already in `/etc/hosts`); `FUZZ` goes **only** in the `Host` header.
- HTTPS: add `-k`.
- Where names come from: comments, notes, certificates, redirects, emails. Any `something.domain` → fuzz `FUZZ.domain`.
- Environment names to expect: `dev`, `test`, `pre`/`preprod`, `staging`, `uat`, `qa` → production is `prod`/`pro`. Found `pro.`? Look for its siblings.
- Every vhost found → add it to `/etc/hosts` and **enumerate from scratch** (`dev`/`staging` are the least protected).

## /etc/hosts

One line per IP: `IP name1 name2 ...` (first match wins).

```bash
echo "10.10.10.5 target.local dev.target.local" | sudo tee -a /etc/hosts   # several names, same IP
grep target.local /etc/hosts                       # check what is already there
getent hosts dev.target.local                      # does my box resolve it now?
sudo sed -i '/target.local/d' /etc/hosts           # clean up when the box is done
```

- When to add an entry: the server **redirects to a name** (`Location: http://target.local/`), the page/cert/source **mentions a name**, or vhost fuzzing **finds one**. Not before.
- A stale entry from an old box (same name, old IP) = "site down" for no reason → check `/etc/hosts` first.
- `curl` without touching `/etc/hosts`: `curl --resolve target.local:443:$IP https://target.local/` (or `-H 'Host: ...'` for plain HTTP).

## IDs

Fuzz numbers only where a number = **different data** (`?id=`, `/invoice/42`, `/user/12`). Numbered images or static files are noise.

```bash
seq -w 0001 0500 > ids.txt          # copy the real FORMAT (leading zeros)
ffuf -u $URL/invoice?id=FUZZ -w ids.txt -fc 404
```

## Hidden parameters

```bash
# GET: keep the real params, -mc all so 400s aren't hidden
ffuf -u "$URL/page?id=1&FUZZ=1" -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt -mc all -fs <size>
# repeat with another value (test, true): some params only react to one type
arjun -u "$URL/page?id=1"     # same idea, automated

# body: form, then JSON (ffuf does NOT set Content-Type for you)
ffuf -u $URL/api -X POST -d 'FUZZ=test' -H 'Content-Type: application/x-www-form-urlencoded' -w burp-parameter-names.txt -fs <size>
ffuf -u $URL/api -X POST -d '{"FUZZ":"test"}' -H 'Content-Type: application/json' -w burp-parameter-names.txt -fs <size>
```

Before fuzzing, read the form: `type="hidden"` inputs are parameters already handed to you.

Two steps:

1. **The name**: any value; you only want the response to *change* (an error counts).
2. **The value**: read the error first, then guess from the name, then fuzz a short list.
   - `debug` / `is_*` → boolean
   - `file` / `path` → LFI
   - `url` / `next` → SSRF / open redirect
   - `cmd` → command injection

```bash
printf '%s\n' true false 1 0 yes no on off admin test ../../etc/passwd > values.txt
ffuf -u "$URL/page?id=1&param=FUZZ" -w values.txt -mc all
```
