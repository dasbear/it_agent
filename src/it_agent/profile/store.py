"""On-disk profile: one YAML file per domain, in its own git repository.

``save`` validates (schema, references, secret lint) *before* touching disk, so
a bad profile never lands. Each save that changes something becomes a commit,
so history and rollback come from git. The head commit hash can be recorded in
the audit log to tie the two together.
"""

from __future__ import annotations

import os
import subprocess  # noqa: S404 - fixed git invocations only
import tempfile
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from it_agent.profile.lint import find_secrets
from it_agent.profile.models import DOMAINS, SCHEMA_VERSION, Profile, ProfileRefError


class ProfileError(Exception):
    """The profile on disk, or one being saved, is invalid."""


_GIT = [
    "git",
    "-c",
    "user.name=it-agent",
    "-c",
    "user.email=it-agent@localhost",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "core.hooksPath=/dev/null",
]


class ProfileStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    # -- git ---------------------------------------------------------------
    def _git(self, *args: str) -> str:
        res = subprocess.run(  # noqa: S603
            [*_GIT, *args], cwd=self.path, capture_output=True, text=True, check=False
        )
        if res.returncode != 0:
            raise ProfileError(f"git {args[0]} failed: {res.stderr.strip()}")
        return res.stdout.strip()

    def _ensure_repo(self) -> None:
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not (self.path / ".git").exists():
            self._git("init", "-q", "-b", "main")

    def head(self) -> str | None:
        if not (self.path / ".git").exists():
            return None
        res = subprocess.run(  # noqa: S603
            [*_GIT, "rev-parse", "--verify", "-q", "HEAD"],
            cwd=self.path,
            capture_output=True,
            text=True,
            check=False,
        )
        return res.stdout.strip() or None

    def history(self, n: int = 20) -> list[str]:
        return (
            self._git("log", f"-{n}", "--format=%h %ad %s", "--date=short").splitlines()
            if self.head()
            else []
        )

    # -- read --------------------------------------------------------------
    def load(self) -> Profile:
        """Missing files mean 'nothing known yet'; invalid files are an error."""
        data: dict[str, Any] = {}
        for filename, (attr, _) in DOMAINS.items():
            f = self.path / filename
            if not f.exists():
                continue
            try:
                raw = yaml.safe_load(f.read_text()) or {}
            except yaml.YAMLError as e:
                raise ProfileError(f"{filename}: invalid YAML: {e}") from e
            if not isinstance(raw, dict):
                raise ProfileError(f"{filename}: must be a mapping")
            data[attr] = raw
        return self._build(data)

    @staticmethod
    def _build(data: dict[str, Any]) -> Profile:
        findings = find_secrets(data)
        if findings:
            raise ProfileError("possible secrets in profile: " + "; ".join(findings))
        version = data.get("meta", {}).get("schema_version", SCHEMA_VERSION)
        if version != SCHEMA_VERSION:
            raise ProfileError(f"unsupported schema_version {version} (expected {SCHEMA_VERSION})")
        try:
            profile = Profile.model_validate(data)
            profile.check_refs()
        except (ValidationError, ProfileRefError) as e:
            raise ProfileError(f"invalid profile: {e}") from e
        return profile

    # -- write -------------------------------------------------------------
    def save(self, profile: Profile, message: str) -> str | None:
        """Validate, write, commit. Returns the head hash (unchanged if nothing changed)."""
        dumped = profile.model_dump(mode="json", exclude_none=True)
        self._build(dumped)  # full validation + secret lint before touching disk
        self._ensure_repo()
        for filename, (attr, _) in DOMAINS.items():
            self._atomic_write(
                self.path / filename,
                yaml.safe_dump(
                    dumped[attr], sort_keys=False, default_flow_style=False, allow_unicode=True
                ),
            )
        self._git("add", "-A")
        if self._git("status", "--porcelain"):
            self._git("commit", "-q", "-m", message)
        return self.head()

    @staticmethod
    def _atomic_write(dest: Path, text: str) -> None:
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".tmp-")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text)
            os.replace(tmp, dest)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
