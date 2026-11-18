"""Secrets backends: connectors ask for a handle, never a secret.

A *handle* (secret ref) names a secret in a backend, in the same form the
profile uses for its ``secret_ref`` fields: ``<backend>:<name>``, e.g.
``env:ssh-pve1``. Code, the gate, the audit log and the model only ever see
the handle. The resolved value is handed to the one consumer that needs it
(the ssh client, as an identity file) and must never be written to output,
exceptions or the audit log.

Backends are looked up by name in a small registry, so a new backend (the
plan is Vaultwarden, once the lab runs one) plugs in here without any
connector changing. For the lab the only backend is ``env`` (decided
2026-11-17):

    handle ``env:ssh-pve1``  ->  environment variable ``IT_AGENT_SECRET_SSH_PVE1``

The name is upper-cased and every non-alphanumeric character becomes an
underscore. For SSH the resolved value is the *path* to the private key
file: key material itself never enters this process at all, the ssh
client reads the file. There is deliberately no fallback: a handle with
no matching variable, or an empty one, is an error, never a reason to try
some default credential.

What a resolved value *is* depends on the connector. For SSH it is a file
path (above). For Proxmox it is the API token secret itself: the value is
held in memory only, sent only in the ``Authorization`` header, and must
never be written to output, exceptions, storage or the audit log.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Protocol

ENV_PREFIX = "IT_AGENT_SECRET_"

_BACKEND_OK = re.compile(r"^[a-z0-9_-]+$")
_NAME_OK = re.compile(r"^[A-Za-z0-9_./-]{1,200}$")


class SecretError(ValueError):
    """A secret ref could not be resolved. Messages name the handle, never a value."""


class SecretsBackend(Protocol):
    """One place secrets can live. ``name`` is the part before the colon."""

    name: str

    def resolve(self, name: str) -> str: ...


def parse_ref(ref: str) -> tuple[str, str]:
    """Split ``<backend>:<name>``, rejecting anything malformed."""
    backend, sep, name = ref.partition(":")
    if not sep or not _BACKEND_OK.match(backend) or not _NAME_OK.match(name):
        raise SecretError(
            f"bad secret ref {ref!r}; use the form <backend>:<name>, e.g. env:ssh-pve1"
        )
    return backend, name


def env_var_name(name: str) -> str:
    """The environment variable an ``env:`` name resolves from."""
    return ENV_PREFIX + re.sub(r"[^A-Z0-9]", "_", name.upper())


class EnvSecrets:
    """Secrets from environment variables (see the module docstring)."""

    name = "env"

    def __init__(self, environ: Mapping[str, str] | None = None):
        self._environ = os.environ if environ is None else environ

    def resolve(self, name: str) -> str:
        var = env_var_name(name)
        value = self._environ.get(var)
        if value is None:
            raise SecretError(f"no secret for handle 'env:{name}': {var} is not set")
        if not value.strip():
            raise SecretError(f"no secret for handle 'env:{name}': {var} is set but empty")
        return value


class Secrets:
    """Dispatch ``<backend>:<name>`` refs to the registered backends."""

    def __init__(self, backends: Mapping[str, SecretsBackend]):
        self._backends = dict(backends)

    def resolve(self, ref: str) -> str:
        backend_name, name = parse_ref(ref)
        backend = self._backends.get(backend_name)
        if backend is None:
            known = ", ".join(sorted(self._backends)) or "none"
            raise SecretError(
                f"unknown secrets backend {backend_name!r} in ref {ref!r} (available: {known})"
            )
        return backend.resolve(name)


def default_secrets(environ: Mapping[str, str] | None = None) -> Secrets:
    """The backends this build ships: env only, Vaultwarden later."""
    env = EnvSecrets(environ)
    return Secrets({env.name: env})
