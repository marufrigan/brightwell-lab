#!/usr/bin/env python3
"""Build the Chapter 11 code: Tom Riley's public repositories on codehub.example, the lab's
stand-in for GitHub. One of them, bw-deploy-scripts, had a .env file and a deploy key committed
and then deleted, so the secrets are gone from the current files but still in the history.

Fictional data for the lab only. The keys are made up here and open nothing anywhere: the AWS
key pair is random letters and the SSH key is a fresh key that no server has ever trusted.
The output is committed (as bare repositories, packed), so readers do not need to run this.

    python3 lab/data/make_code.py      (needs git and python3-cryptography)
"""
import json, os, random, shutil, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SITE = os.path.join(HERE, "..", "web", "sites", "codehub.example")
D = "brightwell-logistics.co.uk"
WORK = ("Tom Riley", "t.riley@BWL-DEV01.brightwell.local")          # git's guess: no email set on his work PC
HOME = ("Tom Riley", "214733+tom-riley-dev@users.noreply.codehub.example")


def fake_aws():
    """A random key pair in AWS's format. Built at run time so no key-shaped text sits in this file."""
    r = random.Random(20250211)
    kid = "AK" + "IA" + "".join(r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    sec = "".join(r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(40))
    return kid, sec


def fake_ssh_key():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    k = ed25519.Ed25519PrivateKey.generate()
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                          serialization.NoEncryption()).decode()
    pub = k.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return pem, pub + " t.riley@BWL-DEV01\n"


README = f"""# bw-deploy-scripts

Small scripts I use to deploy Brightwell Track to our staging server.

- `deploy.sh` copies a build to staging.{D} and restarts PHP
- `nginx/portal.conf` is the nginx config for the customer portal

Settings come from environment variables. Copy `.env.example` to `.env` and fill it in.
"""
DEPLOY_V1 = f"""#!/usr/bin/env bash
# Deploy a Brightwell Track build to staging
set -euo pipefail
source .env
BUILD="$1"
HOST=staging.{D}
rsync -az "$BUILD" deploy@$HOST:/var/www/track/releases/
ssh deploy@$HOST "sudo systemctl restart php7.4-fpm"
"""
DEPLOY_V2 = DEPLOY_V1.replace("php7.4-fpm", "php8.2-fpm").replace("/var/www/track/releases/", "/srv/track/releases/")
ENV_EXAMPLE = """APP_ENV=staging
DB_HOST=
DB_NAME=brightwell_track
DB_USER=
DB_PASSWORD=
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
S3_BACKUP_BUCKET=
AWS_REGION=eu-west-2
"""
NGINX_V1 = f"""server {{
    listen 443 ssl;
    server_name portal.{D};
    root /srv/portal/public;
    index index.php;

    location ~ \\.php$ {{
        include fastcgi_params;
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }}
}}
"""
NGINX_V2 = NGINX_V1.replace("unix:/run/php/php8.2-fpm.sock;", "10.20.1.21:9000;    # php-fpm on app01")


def env_file(kid, sec):
    return f"""# Brightwell Track - staging
APP_ENV=staging
DB_HOST=10.20.1.30
DB_NAME=brightwell_track
DB_USER=track_app
DB_PASSWORD=Tr4ck-St4ging-2025
AWS_ACCESS_KEY_ID={kid}
AWS_SECRET_ACCESS_KEY={sec}
S3_BACKUP_BUCKET=brightwell-track-backups
AWS_REGION=eu-west-2
"""


def git(repo, *args, env=None):
    e = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=repo, LC_ALL="C")
    e.update(env or {})
    return subprocess.run(["git", *args], cwd=repo, env=e, check=True, capture_output=True, text=True).stdout


def commit(repo, who, when, msg, files=None, delete=()):
    for path, text in (files or {}).items():
        p = os.path.join(repo, path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        if path.endswith(".sh"):
            os.chmod(p, 0o755)
        git(repo, "add", path)
    for path in delete:
        git(repo, "rm", "-q", path)
    env = {"GIT_AUTHOR_NAME": who[0], "GIT_AUTHOR_EMAIL": who[1], "GIT_AUTHOR_DATE": when,
           "GIT_COMMITTER_NAME": who[0], "GIT_COMMITTER_EMAIL": who[1], "GIT_COMMITTER_DATE": when}
    git(repo, "commit", "-q", "-m", msg, env=env)


def publish(work, owner, name):
    """Copy a work repo to the site as a packed bare repo that plain HTTP can serve (git's dumb protocol)."""
    dest = os.path.join(SITE, owner, name + ".git")
    shutil.rmtree(dest, ignore_errors=True)
    subprocess.run(["git", "clone", "-q", "--bare", work, dest], check=True)
    git(dest, "remote", "remove", "origin")
    git(dest, "repack", "-a", "-d", "-q")
    git(dest, "prune-packed")
    git(dest, "update-server-info")
    for junk in ("hooks", "description", "packed-refs.lock", "FETCH_HEAD"):
        p = os.path.join(dest, junk)
        shutil.rmtree(p, ignore_errors=True) if os.path.isdir(p) else (os.path.exists(p) and os.remove(p))
    with open(os.path.join(dest, "description"), "w") as f:
        f.write(f"{owner}/{name}\n")


def head_files(work):
    names = git(work, "ls-files").split()
    return {n: open(os.path.join(work, n)).read() for n in names}


def main():
    kid, sec = fake_aws()
    key, pub = fake_ssh_key()
    tmp = tempfile.mkdtemp()
    repos = []

    # bw-deploy-scripts: the leak
    w = os.path.join(tmp, "bw-deploy-scripts"); os.makedirs(w)
    git(w, "init", "-q", "-b", "main")
    commit(w, WORK, "2025-02-11T10:14:05+00:00", "Initial commit: deploy script for Brightwell Track",
           {"README.md": README, "deploy.sh": DEPLOY_V1})
    commit(w, WORK, "2025-02-11T16:02:41+00:00", "Add staging settings",
           {".env": env_file(kid, sec)})
    commit(w, WORK, "2025-02-12T09:03:17+00:00", "Add deploy key for git.dev",
           {"keys/bw_deploy": key, "keys/bw_deploy.pub": pub})
    commit(w, WORK, "2025-02-12T09:21:52+00:00", "Remove secrets, use .env.example instead",
           {".gitignore": ".env\nkeys/\n", ".env.example": ENV_EXAMPLE},
           delete=(".env", "keys/bw_deploy", "keys/bw_deploy.pub"))
    commit(w, HOME, "2026-06-03T20:47:10+01:00", "Portal nginx config",
           {"nginx/portal.conf": NGINX_V1})
    commit(w, HOME, "2026-11-18T21:15:33+00:00", "PHP 8.2: fastcgi_pass to app01, new release path",
           {"nginx/portal.conf": NGINX_V2, "deploy.sh": DEPLOY_V2})
    publish(w, "tom-riley-dev", "bw-deploy-scripts")
    repos.append(dict(name="bw-deploy-scripts", description="Deploy scripts for Brightwell Track (staging)",
                      language="Shell", created_at="2025-02-11T10:15:02Z", pushed_at="2026-11-18T21:16:04Z",
                      files=head_files(w)))

    # dotfiles: an SSH config that names the git server and his logon
    w = os.path.join(tmp, "dotfiles"); os.makedirs(w)
    git(w, "init", "-q", "-b", "main")
    commit(w, HOME, "2025-09-07T14:02:11+01:00", "My dotfiles", {
        ".bashrc": "export EDITOR=vim\nalias ll='ls -la'\nalias gs='git status'\n",
        ".gitconfig": "[user]\n    name = Tom Riley\n[init]\n    defaultBranch = main\n",
        ".ssh/config": f"Host gitdev\n    HostName git.dev.{D}\n    User t.riley\n    IdentityFile ~/.ssh/bw_deploy\n\n"
                       f"Host staging\n    HostName staging.{D}\n    User deploy\n",
    })
    publish(w, "tom-riley-dev", "dotfiles")
    repos.append(dict(name="dotfiles", description="My shell and SSH settings", language="Shell",
                      created_at="2025-09-07T13:02:40Z", pushed_at="2025-09-07T13:02:40Z", files=head_files(w)))

    # advent-of-code-2025: nothing to do with work, as most of a developer's repositories are
    w = os.path.join(tmp, "advent-of-code-2025"); os.makedirs(w)
    git(w, "init", "-q", "-b", "main")
    commit(w, HOME, "2025-12-01T07:12:44+00:00", "Day 1",
           {"day01.py": "import sys\nprint(sum(int(x) for x in sys.stdin.read().split()))\n"})
    publish(w, "tom-riley-dev", "advent-of-code-2025")
    repos.append(dict(name="advent-of-code-2025", description="Puzzles, in Python", language="Python",
                      created_at="2025-12-01T07:13:30Z", pushed_at="2025-12-01T07:13:30Z", files=head_files(w)))

    shutil.rmtree(tmp)
    data = {"_comment": "codehub.example, the lab's stand-in for GitHub (Chapter 11). Current files of each repository, "
                        "for the code search API. Built by make_code.py. Fictional data for the lab only.",
            "users": {"tom-riley-dev": {"login": "tom-riley-dev", "id": 214733, "type": "User", "name": "Tom Riley",
                                        "company": None, "blog": "", "location": "Leeds, UK",
                                        "bio": "Developer, logistics. PHP, Laravel, a bit of Go.",
                                        "public_repos": len(repos), "created_at": "2025-02-11T10:09:51Z"}},
            "repos": {"tom-riley-dev": repos}}
    with open(os.path.join(HERE, "codehub.json"), "w") as f:
        json.dump(data, f, indent=1)
        f.write("\n")
    print("codehub ok")


if __name__ == "__main__":
    main()
