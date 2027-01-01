"""Planted bandit proof file - Security Phase 1 CI proof A (not real code)."""

import hashlib
import subprocess


def planted():
    subprocess.call("echo planted", shell=True)
    return hashlib.md5(b"planted").hexdigest()
