# 1. Toolbox

[← Index](README.md)

- [Raw HTTP with curl](#raw-http-with-curl)
- [Status codes](#status-codes)
- [Cookies](#cookies)
- [Burp Suite](#burp-suite)
- [Wordlists](#wordlists)

---

## Raw HTTP with curl

```bash
curl -i $URL                          # headers + body
curl -I $URL                          # headers only (HEAD)
curl -v $URL                          # full exchange (request and response)
curl -X OPTIONS -i $URL/path          # which verbs it accepts (check the Allow header)
curl -L $URL                          # follow redirects
curl -k https://$IP                   # ignore the certificate
curl -x http://127.0.0.1:8080 $URL    # go through Burp
curl --path-as-is $URL/a/../b         # send ../ as-is (curl normally "cleans" it)
```

Sending data:

```bash
curl -X POST -d 'user=a&pass=b' $URL/login
curl -X POST -H 'Content-Type: application/json' -d '{"user":"a"}' $URL/api/login
curl -i $URL/api/export -H 'X-Api-Key: KEY' -H 'Content-Type: application/json' -d '{"format":"csv"}'  # -d implies POST
curl -G $URL/s.php --data-urlencode 'cmd=ls -la /'       # GET param, spaces/symbols encoded for you
curl -G $URL/s.php --data-urlencode 'cmd@rev.txt'        # same, value read from a LOCAL file (no quoting fights)
curl -s $URL/login | grep -iE '<form|<input'             # method, action and field names before posting
```

Cookies, vhosts, files:

```bash
curl -b 'session=abc123' $URL/panel   # send a cookie
curl -c cookies.txt -b cookies.txt ...  # save and reuse cookies
curl -H 'Host: admin.target.local' $URL  # switch vhost
curl -k -o loot.zip $URL/backup.zip   # download to a file (-O keeps the remote name)
curl -F 'file=@shell.php' -b 'session=abc' $URL/upload   # multipart upload; "file" = the <input type=file name=...>
curl -F 'file=@s.pht;type=image/gif;filename=x.pht' $URL/upload  # lie about Content-Type / filename
```

Writing a payload file with quotes, `$`, `<`, `>` inside (heredoc; quoted `'EOF'` = copy as-is):

```bash
cat > rev.txt <<'EOF'
...anything, copied literally...
EOF
```

URL anatomy: `/path?param1=a&param2=b`. Before `?` = path, after = parameters, `&` joins them.
GET puts params in the URL; POST puts them in the body (`-d`), labelled by `Content-Type`.

## Status codes

| Code | What it means for me |
|---|---|
| 200 | It exists and I can see it |
| 301/302 | Redirect: check where it goes (`Location`) |
| 400 | Bad request: the server read my input and didn't like it (often = known param, bad value) |
| 401 | Asks for authentication |
| 403 | **Exists** but I'm not allowed → note it, fuzz inside it, come back |
| 404 | Doesn't exist (or pretends not to: compare sizes) |
| 405 | The resource exists, the **verb** doesn't → try others (`Allow`) |
| 500 | I broke it: read the error, it often leaks tech/paths |

## Cookies

`Set-Cookie` = server → me (in the response). `Cookie` = me → server (in every request after).
Coat-check ticket: they hand it to you, you show it back.

Cookie flags:

- `HttpOnly`: JS can't read it → XSS can't steal it.
- `Secure`: HTTPS only.
- `SameSite`: CSRF protection.

## Burp Suite

| Tool | What for |
|---|---|
| Proxy → HTTP history | See everything the site does |
| Repeater (`Ctrl+R`) | Edit and resend a request by hand |
| Intruder (`Ctrl+I`) | Fuzzing/brute force on a `§x§` position |
| Decoder | Base64, URL, hex... |
| Comparer | Diff two responses |

Burp listens on 8080: run local test apps on another port.

## Wordlists

| Use | Path on Kali |
|---|---|
| Paths (fast) | `/usr/share/wordlists/dirb/common.txt` |
| Paths (big) | `/usr/share/wordlists/dirb/big.txt` |
| Paths (medium) | `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt` |
| Paths (Spanish) | `/usr/share/wordlists/dirb/spanish.txt` |
| Files | `/usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt` |
| Subdomains/vhosts | `/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt` |
| Parameters | `/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt` |
| Usernames | `/usr/share/seclists/Usernames/top-usernames-shortlist.txt` |
| Passwords | `/usr/share/wordlists/rockyou.txt` |

**Pick the list by what you're looking for**, by its name:

- `*-directories` → folder names. Won't find `config.php`.
- `*-files` → file names.
- `*-extensions` → **endings** (`.php`, `.bak`), for `index.FUZZ`. Not names, and no editor leftovers like `~`.
- `*-lowercase` → everything lowercased. Linux paths are case-sensitive, so it misses `.DS_Store`, `.git/HEAD`...

Does my list even contain what I'm after? Check before running it:

```bash
grep -ril 'ds_store' /usr/share/seclists/Discovery/Web-Content/ | head
```

Lists whose lines start with `/` → drop the slash from the URL: `-u $URL/dirFUZZ`, not `$URL/dir/FUZZ`.

A **small list built for the case** (5-10 lines with `printf`) beats a huge generic one.
