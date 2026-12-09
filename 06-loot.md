# 6. Loot and credentials

[← Index](README.md)

- [What to note](#what-to-note)
- [Password reuse](#password-reuse)
- [Downloaded files](#downloaded-files)

---

## What to note

From any file, repo, dump or debug output:

- **Passwords** → [try them everywhere](#password-reuse).
- **Password patterns** (`Env-Service-Year!`) → build a short candidate list.
- **Usernames and email format** (commit authors, `jsmith@` → first initial + surname) → guess other users.
- **Authors in comments** (`// created by jdoe`) → the username to pair with the password found in that file.
- **API keys / tokens** (`sk_live_` = production) → critical finding.
- **Internal IPs and hostnames** → new targets (vhosts, pivoting).
- **`/etc/passwd`**: users with a real shell (`/bin/bash`, `/bin/sh`) = real accounts to target. Read comments too.
- **`.env` files**: where apps keep their secrets. Check `/.env` and every repo.
- **Connection strings (DSN)** `postgres://user:pass@db.internal:5432/app` → user, password, internal host, port.
  Talk to it with its own client (`psql`, `mysql`), not `curl`. Can't reach it from outside? Note it: it's for later (pivoting, creds reuse).
- **Connection refused vs timeout**: refused = host is there, port closed; timeout = something drops the traffic (firewall / unreachable).

## Password reuse

A DB password you can't use directly (DB only listens on the server's `127.0.0.1`) is still gold: people reuse passwords.

Every new credential → list **every** place that takes a login and try it there:

- web logins and panels (every vhost)
- HTTP Basic auth
- SSH, FTP, SMB
- databases
- other users with the same password

Login worked? Look at the response **status and headers**, not just the page: `302` + `Set-Cookie` = in. Send that cookie back with `Cookie:`.

Testing a user/pass with curl:

```bash
curl -s $URL/login | grep -iE '<form|<input'    # 1. read the form: action = where to POST, name= = field names
curl -si $URL/ACTION -d 'user=WRONG&pass=WRONG' # 2. baseline: what a failed login looks like (status, size, message)
curl -si $URL/ACTION -d 'user=USER&pass=PASS'   # 3. real try (-d = POST form). Different from baseline? 302 + Set-Cookie = in
curl -si $URL/api/login -H 'Content-Type: application/json' -d '{"user":"USER","pass":"PASS"}'   # JSON login
curl -s -c jar.txt $URL/ACTION -d 'user=USER&pass=PASS'   # log in and SAVE the session cookie...
curl -s -b jar.txt $URL/panel                             # ...then use it on private pages
curl -si -u 'USER:PASS' $URL/admin              # HTTP Basic auth (browser popup): 200 = in, 401 = wrong
```

Field names and the URL come from the `<form>`, never guess them: the page with the form and the `action` that receives the POST are often different files.

## Downloaded files

**`file` it first** (a saved 404 page named `.zip` is still HTML).

```bash
file loot.*                            # what is it really?
unzip loot.zip                         # asks for the password (-P 'pass' leaves it in bash history)
zip2john loot.zip > zip.hash && john zip.hash --wordlist=/usr/share/wordlists/rockyou.txt  # no password? crack it
sqlite3 app.db                         # SQLite = a single file, no server needed
  .tables                              #   list tables
  .schema users                        #   columns of a table
  SELECT * FROM users;                 #   dump it (look for user/pass/hash/role)
  .quit
```
