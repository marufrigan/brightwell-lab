# Chapter 11 cheat sheet: Code and Secret Leaks

Passive. If you find a live secret, stop and tell the client. Never use it.

| Command | What it does |
|---|---|
| `curl -s https://api.github.com/users/<name>/repos \| jq -r '.[].name'` | A user's public repositories |
| `curl -s -H "Authorization: Bearer $TOKEN" "https://api.github.com/search/code?q=<words>"` | Search public code (needs a token) |
| `git clone <url> <folder>` | Download a repository with its whole history |
| `git log --oneline` | One line per commit |
| `git log --diff-filter=D --name-only` | Commits that deleted files, and the files |
| `git show <commit>^:<file>` | A file as it was just before a commit |
| `git log -p \| grep -iE '^[+-].*password'` | Every added or removed line that mentions a password |
| `git log --format='%an <%ae>' \| sort \| uniq -c` | Every author name and email address |
| `trufflehog git file://. --no-verification 2>/dev/null` | Find secrets in every commit, without testing them |
| `trufflehog git <url> --no-verification --json` | The same, straight from a repository's address, as JSON |
