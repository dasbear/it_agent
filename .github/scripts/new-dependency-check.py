#!/usr/bin/env python3
# fmt: off
# ruff: noqa -- shared vendored CI script (security-phase1/assets), kept in sync across repos; repo ruff rules are tuned for src/ and tests/
"""New-dependency registry check (SECURITY-PLAN.md §1.7(1)B).

Diffs the dependency manifests of the PR head against the base branch and
checks every *newly added* package against registry metadata (npm / PyPI):

  * package does not exist in the registry            -> FAIL (slopsquat shape)
  * package first published < NEW_PACKAGE_MIN_AGE_DAYS -> FAIL (default 30)
  * new version of an existing package published
    < NEW_VERSION_MIN_AGE_DAYS ago                     -> FAIL (default 7),
    unless SECURITY_FIX=true (a security fix is the one case where the
    freshness risk is the smaller risk)
  * new package name within edit distance 1 of a well-known package it
    is not                                             -> FAIL (typosquat shape)

OVERRIDE=true (set by the workflow when the PR carries Dylan's override
label) downgrades every FAIL to a loud warning — the override is recorded
on the PR itself, per Decision 5.

Usage: new-dependency-check.py <base-ref>
Env:   NEW_PACKAGE_MIN_AGE_DAYS (30), NEW_VERSION_MIN_AGE_DAYS (7),
       OVERRIDE (true/false), SECURITY_FIX (true/false)
Exit:  0 = pass (warnings allowed), 1 = at least one unexcused violation,
       2 = the check itself could not run (treated as failure by CI).
"""

import json
import os
import re
import subprocess
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone

NEW_PKG_DAYS = float(os.environ.get("NEW_PACKAGE_MIN_AGE_DAYS", "30"))
NEW_VER_DAYS = float(os.environ.get("NEW_VERSION_MIN_AGE_DAYS", "7"))
OVERRIDE = os.environ.get("OVERRIDE", "").lower() == "true"
SECURITY_FIX = os.environ.get("SECURITY_FIX", "").lower() == "true"

WELL_KNOWN_NPM = {
    "react", "react-dom", "express", "lodash", "axios", "chalk", "commander",
    "debug", "dotenv", "moment", "uuid", "request", "webpack", "typescript",
    "eslint", "prettier", "jest", "mocha", "next", "vue", "angular", "zod",
    "prisma", "@prisma/client", "pg", "mysql2", "redis", "socket.io",
    "jsonwebtoken", "bcrypt", "cors", "morgan", "yargs", "inquirer", "semver",
    "glob", "rimraf", "cross-env", "nodemon", "ts-node", "vitest",
}
WELL_KNOWN_PYPI = {
    "requests", "numpy", "pandas", "flask", "django", "fastapi", "pydantic",
    "sqlalchemy", "pytest", "boto3", "urllib3", "certifi", "setuptools",
    "pip", "wheel", "cryptography", "pyyaml", "jinja2", "click", "tqdm",
    "pillow", "scipy", "matplotlib", "openai", "anthropic", "httpx", "aiohttp",
    "celery", "redis", "psycopg2", "pymongo", "lxml", "beautifulsoup4",
}

violations = []   # (severity, message) severity: FAIL or WARN
notes = []


def fail(msg):
    violations.append(("WARN" if OVERRIDE else "FAIL", msg))


def warn(msg):
    violations.append(("WARN", msg))


def git_show(ref, path):
    r = subprocess.run(["git", "show", f"{ref}:{path}"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return None
    return r.stdout


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "new-dependency-check/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310 -- URLs are built only from hardcoded https registry bases in this script (registry.npmjs.org / pypi.org) with package names URL-quoted
        return json.load(resp)


def parse_dt(s):
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None


def age_days(dt):
    return (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0


def levenshtein(a, b):
    if abs(len(a) - len(b)) > 1:
        return 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquat_check(name, well_known):
    base = name.lower()
    for famous in well_known:
        if base == famous.lower():
            return
    for famous in well_known:
        if levenshtein(base, famous.lower()) == 1:
            fail(f"typosquat shape: '{name}' is within edit distance 1 of "
                 f"well-known package '{famous}' and is not that package")


# ---------------------------------------------------------------- npm ------
def npm_manifest(text):
    if text is None:
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    deps = {}
    for section in ("dependencies", "devDependencies", "peerDependencies",
                    "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            deps[name] = spec
    return deps


def npm_lock_versions(text):
    if text is None:
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    out = {}
    for path, info in (data.get("packages") or {}).items():
        if path.startswith("node_modules/"):
            name = path[len("node_modules/"):].split("node_modules/")[-1]
            if "version" in info:
                out[name] = info["version"]
    for name, info in (data.get("dependencies") or {}).items():
        if isinstance(info, dict) and "version" in info:
            out.setdefault(name, info["version"])
    return out


def npm_concrete_version(spec, lock, name):
    if name in lock:
        return lock[name]
    if spec is None:
        return None
    s = spec.strip()
    if any(tok in s for tok in ("*", "x", "||", " - ", ":", "/")) and not s.startswith("@"):
        if ":" in s or "/" in s:
            return None  # alias / file / git spec — not a registry version
    m = re.match(r"^[\^~>=<\s]*(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)", s)
    return m.group(1) if m else None


def check_npm(base_ref):
    head = npm_manifest(git_show("HEAD", "package.json"))
    if not head:
        return
    base = npm_manifest(git_show(base_ref, "package.json"))
    lock = npm_lock_versions(git_show("HEAD", "package-lock.json"))
    for name, spec in sorted(head.items()):
        is_new_pkg = name not in base
        version_changed = (not is_new_pkg) and base.get(name) != spec
        if not is_new_pkg and not version_changed:
            continue
        if isinstance(spec, str) and (spec.startswith(("file:", "link:", "git", "http"))):
            notes.append(f"npm {name}: non-registry spec '{spec}' — skipped registry check")
            continue
        url = "https://registry.npmjs.org/" + urllib.request.quote(name, safe="@")
        try:
            data = fetch_json(url)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                fail(f"npm package '{name}' does NOT exist in the registry "
                     f"(hallucinated/slopsquat shape)")
                continue
            warn(f"npm {name}: registry lookup failed (HTTP {e.code}) — could not verify age")
            continue
        except Exception as e:  # network etc.
            warn(f"npm {name}: registry lookup error ({e}) — could not verify age")
            continue
        times = data.get("time") or {}
        if is_new_pkg:
            typosquat_check(name, WELL_KNOWN_NPM)
            created = parse_dt(times.get("created"))
            if created is None:
                warn(f"npm {name}: no creation date in registry metadata")
            else:
                age = age_days(created)
                if age < NEW_PKG_DAYS:
                    fail(f"npm NEW package '{name}' first published {age:.1f} days ago "
                         f"(< {NEW_PKG_DAYS:g}-day minimum, Decision 5)")
                else:
                    notes.append(f"npm {name}: new package, {age:.0f} days old — OK")
        if version_changed or is_new_pkg:
            ver = npm_concrete_version(spec, lock, name)
            if ver and ver in times:
                pub = parse_dt(times[ver])
                if pub is not None:
                    age = age_days(pub)
                    if age < NEW_VER_DAYS:
                        if SECURITY_FIX:
                            warn(f"npm {name}@{ver}: version is {age:.1f} days old "
                                 f"(< {NEW_VER_DAYS:g}) — allowed for a security fix")
                        else:
                            fail(f"npm {name}@{ver}: version published {age:.1f} days ago "
                                 f"(< {NEW_VER_DAYS:g}-day minimum for new versions, Decision 5)")
                    else:
                        notes.append(f"npm {name}@{ver}: version {age:.0f} days old — OK")
            elif ver:
                warn(f"npm {name}@{ver}: version not found in registry time map — could not verify age")


# --------------------------------------------------------------- PyPI ------
def pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirement(line):
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith(("-", "git+", "http")):
        return None, None
    m = re.match(r"^([A-Za-z0-9._-]+)(\[[^\]]*\])?\s*(.*)$", line)
    if not m:
        return None, None
    name, _extras, spec = m.groups()
    ver = None
    m2 = re.search(r"==\s*([A-Za-z0-9.!+*-]+)", spec or "")
    if m2:
        ver = m2.group(1).rstrip("*") if not m2.group(1).endswith(".*") else None
    if ver is None:
        m3 = re.search(r"(?:>=|~=|<=|>|<)\s*([A-Za-z0-9.!+-]+)", spec or "")
        if m3:
            ver = m3.group(1)
    return name, ver


def pypi_manifests(ref):
    """Return {normalized_name: (display_name, version_or_None)}."""
    deps = {}
    pp = git_show(ref, "pyproject.toml")
    if pp:
        try:
            import tomllib
            data = tomllib.loads(pp)
            reqs = list((data.get("project") or {}).get("dependencies") or [])
            for group in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
                reqs.extend(group)
            for grp in ((data.get("dependency-groups") or {}).values()):
                if isinstance(grp, list):
                    reqs.extend(r for r in grp if isinstance(r, str))
            for req in reqs:
                name, ver = parse_requirement(req)
                if name:
                    deps[pep503(name)] = (name, ver)
        except Exception as e:
            warn(f"pyproject.toml parse failed at {ref}: {e}")
    for fname in ("requirements.txt", "requirements-dev.txt"):
        text = git_show(ref, fname)
        if text:
            for line in text.splitlines():
                name, ver = parse_requirement(line)
                if name:
                    deps[pep503(name)] = (name, ver)
    return deps


def pypi_uv_lock_versions(ref):
    text = git_show(ref, "uv.lock")
    if not text:
        return {}
    try:
        import tomllib
        data = tomllib.loads(text)
        return {pep503(p["name"]): p.get("version") for p in data.get("package", []) if "name" in p}
    except Exception:
        return {}


def check_pypi(base_ref):
    head = pypi_manifests("HEAD")
    if not head:
        return
    base = pypi_manifests(base_ref)
    lock = pypi_uv_lock_versions("HEAD")
    for norm, (name, spec_ver) in sorted(head.items()):
        is_new_pkg = norm not in base
        version_changed = (not is_new_pkg) and base[norm][1] != spec_ver
        if not is_new_pkg and not version_changed:
            continue
        try:
            data = fetch_json(f"https://pypi.org/pypi/{urllib.request.quote(norm)}/json")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                fail(f"PyPI package '{name}' does NOT exist in the registry "
                     f"(hallucinated/slopsquat shape)")
                continue
            warn(f"PyPI {name}: registry lookup failed (HTTP {e.code}) — could not verify age")
            continue
        except Exception as e:
            warn(f"PyPI {name}: registry lookup error ({e}) — could not verify age")
            continue
        releases = data.get("releases") or {}
        all_times = [parse_dt(f.get("upload_time_iso_8601") or f.get("upload_time"))
                     for files in releases.values() for f in files]
        all_times = [t for t in all_times if t is not None]
        if is_new_pkg:
            typosquat_check(name, WELL_KNOWN_PYPI)
            if not all_times:
                warn(f"PyPI {name}: no release timestamps in registry metadata")
            else:
                age = age_days(min(all_times))
                if age < NEW_PKG_DAYS:
                    fail(f"PyPI NEW package '{name}' first published {age:.1f} days ago "
                         f"(< {NEW_PKG_DAYS:g}-day minimum, Decision 5)")
                else:
                    notes.append(f"PyPI {name}: new package, {age:.0f} days old — OK")
        if version_changed or is_new_pkg:
            ver = lock.get(norm) or spec_ver
            if ver and ver in releases and releases[ver]:
                times = [parse_dt(f.get("upload_time_iso_8601") or f.get("upload_time"))
                         for f in releases[ver]]
                times = [t for t in times if t is not None]
                if times:
                    age = age_days(min(times))
                    if age < NEW_VER_DAYS:
                        if SECURITY_FIX:
                            warn(f"PyPI {name}=={ver}: version is {age:.1f} days old "
                                 f"(< {NEW_VER_DAYS:g}) — allowed for a security fix")
                        else:
                            fail(f"PyPI {name}=={ver}: version published {age:.1f} days ago "
                                 f"(< {NEW_VER_DAYS:g}-day minimum for new versions, Decision 5)")
                    else:
                        notes.append(f"PyPI {name}=={ver}: version {age:.0f} days old — OK")
            elif ver:
                warn(f"PyPI {name}=={ver}: version not found in registry releases — could not verify age")


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    base_ref = sys.argv[1]
    if subprocess.run(["git", "rev-parse", "--verify", base_ref],
                      capture_output=True).returncode != 0:
        print(f"::error::base ref '{base_ref}' not available (fetch-depth: 0 required)")
        return 2
    changed = subprocess.run(["git", "diff", "--name-only", f"{base_ref}...HEAD"],
                             capture_output=True, text=True).stdout
    manifests = [f for f in ("package.json", "pyproject.toml", "requirements.txt",
                             "requirements-dev.txt")
                 if f in changed.splitlines() or git_show("HEAD", f) is not None and f in changed]
    print(f"New-dependency check vs {base_ref} "
          f"(new package >= {NEW_PKG_DAYS:g}d, new version >= {NEW_VER_DAYS:g}d, "
          f"override={OVERRIDE}, security_fix={SECURITY_FIX})")
    check_npm(base_ref)
    check_pypi(base_ref)
    for n in notes:
        print(f"  ok: {n}")
    hard_fail = False
    for sev, msg in violations:
        if sev == "FAIL":
            hard_fail = True
            print(f"::error::{msg}")
        else:
            print(f"::warning::{msg}")
    if not violations and not notes:
        print("  no new or changed registry dependencies in this PR")
    if hard_fail:
        print("RESULT: FAIL — a new dependency violates the age/existence rules "
              "(SECURITY-PLAN.md §1.7(1)B, Decision 5). Dylan can override by "
              "applying the 'dependency-age-override' label, which is recorded on the PR.")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
