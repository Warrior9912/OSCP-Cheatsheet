# OSCP Cheat Sheet

Commands and methodology notes, organized by attack phase.
One file per phase: open the one you need, use its contents list to jump.

| # | File | What's inside |
|---|---|---|
| 1 | [Toolbox](01-toolbox.md) | curl, Burp, status codes, cookies, which wordlist for what |
| 2 | [Web recon](02-web-recon.md) | Fingerprinting, SPA vs MPA, client-side secrets, verbose errors |
| 3 | [Web fuzzing](03-web-fuzzing.md) | Paths, files, backups, vhosts, IDs, hidden parameters |
| 4 | [Source and file leaks](04-source-leaks.md) | Exposed `.git`, `.DS_Store`, editor leftovers, `phpinfo()` |
| 5 | [Web exploitation](05-web-exploitation.md) | Public exploits, path traversal, brute force, IP bypass, file upload, reverse shell |
| 6 | [Loot and credentials](06-loot.md) | What to note, password reuse, downloaded files, SQLite |
| 7 | [Gotchas that already got me](07-gotchas.md) | Mistakes I made once and don't want to repeat |

## Variables used in the examples

```bash
export IP=10.10.10.10        # target
export URL=http://$IP        # web base URL
export LHOST=10.10.14.5      # my Kali
```

## Methodology

1. **Recon first, exploit later.** Write down everything you see (headers, paths, versions).
   Quick notes without leaving the terminal (add to `~/.zshrc`):
   ```bash
   n() { echo "$(date +%H:%M) $*" >> ~/notes.md; }
   n "found /api, key in config.php.save"     # quote anything with & ? $
   ```
   Keep an **"unused leads"** list: when stuck, the answer is usually there.
2. Browse the site like a normal user with Burp capturing.
3. Identify the tech stack (backend, framework, frontend) → look up CVEs for that version.
4. SPA? Read the JS: endpoints, API routes, secrets.
5. Fuzzing: paths → extensions/backups → vhosts → parameters.
6. Every new finding (path, vhost, credential) = **enumerate again** from there.
7. Every new credential = **try it everywhere** before brute forcing anything.
