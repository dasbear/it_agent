"""Built-in declarative runbooks (first 7 operational runbooks for the lab).

Every runbook uses strictly validated parameters rendered into fixed argv
tuples — never a shell — and defines preconditions, dry-run preview where
applicable, mutating steps, verification, and rollback.
"""

from __future__ import annotations

from pathlib import Path

from it_agent.gate import Tier
from it_agent.runbooks.model import CommandStep, ParamSpec, Runbook, load_runbook_yaml

BUILTIN_RUNBOOKS: tuple[Runbook, ...] = (
    Runbook(
        id="restart-service",
        title="Restart systemd service",
        description="Restart a named systemd service and confirm it returns to active.",
        tier=Tier.ACT,
        risk="low",
        trigger="A service is hung, unresponsive, or needs a restart after a config reload.",
        params=(
            ParamSpec(
                name="service",
                kind="service",
                description="systemd unit name (e.g. nginx, docker, ssh)",
            ),
        ),
        preconditions=(
            CommandStep(
                id="unit-exists",
                description="Verify the systemd unit definition exists on the host",
                argv_template=("systemctl", "cat", "{service}"),
            ),
        ),
        steps=(
            CommandStep(
                id="restart",
                description="Restart the systemd unit",
                argv_template=("systemctl", "restart", "{service}"),
                dry_run_argv_template=("systemctl", "status", "--no-pager", "{service}"),
            ),
        ),
        verify=(
            CommandStep(
                id="is-active",
                description="Confirm the unit reports active",
                argv_template=("systemctl", "is-active", "{service}"),
            ),
        ),
        rollback=(
            CommandStep(
                id="reload-or-restart",
                description="Attempt clean reload-or-restart and collect unit state",
                argv_template=("systemctl", "reload-or-restart", "{service}"),
            ),
        ),
    ),
    Runbook(
        id="renew-cert",
        title="Renew TLS certificate",
        description="Renew an expiring Let's Encrypt certificate via certbot and verify.",
        tier=Tier.ACT,
        risk="low",
        trigger="Monitor cert check warns that a TLS certificate is nearing expiry.",
        params=(
            ParamSpec(
                name="domain",
                kind="domain",
                description="certificate name / domain (e.g. git.example.com)",
            ),
            ParamSpec(
                name="proxy_service",
                kind="service",
                description="web or proxy service to reload after renewal",
                required=False,
                default="nginx",
            ),
        ),
        preconditions=(
            CommandStep(
                id="cert-exists",
                description="Confirm certbot manages this certificate",
                argv_template=("certbot", "certificates", "--cert-name", "{domain}"),
            ),
        ),
        steps=(
            CommandStep(
                id="certbot-renew",
                description="Run non-interactive certbot renewal for the certificate",
                argv_template=("certbot", "renew", "--cert-name", "{domain}", "--non-interactive"),
                dry_run_argv_template=("certbot", "renew", "--cert-name", "{domain}", "--dry-run"),
                timeout=120.0,
            ),
            CommandStep(
                id="reload-proxy",
                description="Reload the web/proxy service so it serves the renewed certificate",
                argv_template=("systemctl", "reload", "{proxy_service}"),
                dry_run_argv_template=("systemctl", "is-active", "{proxy_service}"),
            ),
        ),
        verify=(
            CommandStep(
                id="verify-cert",
                description="Inspect renewed certificate details",
                argv_template=("certbot", "certificates", "--cert-name", "{domain}"),
            ),
            CommandStep(
                id="verify-proxy",
                description="Confirm the web/proxy service is still active",
                argv_template=("systemctl", "is-active", "{proxy_service}"),
            ),
        ),
        rollback=(
            CommandStep(
                id="rollback-reload-proxy",
                description="Reload the web/proxy service to recover clean listener state",
                argv_template=("systemctl", "reload-or-restart", "{proxy_service}"),
            ),
        ),
    ),
    Runbook(
        id="rotate-logs",
        title="Force log rotation",
        description="Run logrotate against a validated config file to reclaim disk space.",
        tier=Tier.ACT,
        risk="low",
        trigger="Monitor disk check reports high disk usage caused by growing logs.",
        params=(
            ParamSpec(
                name="config",
                kind="path",
                description="logrotate config path (default: /etc/logrotate.conf)",
                required=False,
                default="/etc/logrotate.conf",
            ),
        ),
        preconditions=(
            CommandStep(
                id="config-exists",
                description="Verify the logrotate configuration file exists",
                argv_template=("test", "-f", "{config}"),
            ),
        ),
        steps=(
            CommandStep(
                id="logrotate-force",
                description="Force log rotation with the specified config",
                argv_template=("logrotate", "-f", "{config}"),
                dry_run_argv_template=("logrotate", "-d", "{config}"),
                timeout=60.0,
            ),
        ),
        verify=(
            CommandStep(
                id="disk-check",
                description="Verify filesystem usage after rotation",
                argv_template=("df", "-P", "-k"),
            ),
        ),
        rollback=(
            CommandStep(
                id="noop-non-destructive",
                description="Log rotation archives old files non-destructively; confirm status",
                argv_template=("logrotate", "-d", "{config}"),
            ),
        ),
    ),
    Runbook(
        id="patch-host",
        title="Patch Debian/Ubuntu host",
        description="Refresh apt indexes and apply available package upgrades non-interactively.",
        tier=Tier.PROPOSE,
        risk="medium",
        trigger="Monitor patches check reports pending security or package updates.",
        params=(),
        preconditions=(
            CommandStep(
                id="dpkg-clean",
                description="Ensure package database is in a clean state before patching",
                argv_template=("dpkg", "--audit"),
            ),
            CommandStep(
                id="disk-headroom",
                description="Record current filesystem usage before upgrades",
                argv_template=("df", "-P", "-k", "/"),
            ),
        ),
        steps=(
            CommandStep(
                id="apt-update",
                description="Refresh apt package metadata",
                argv_template=("apt-get", "update", "-q"),
                dry_run_argv_template=("apt-get", "--simulate", "upgrade"),
                timeout=120.0,
            ),
            CommandStep(
                id="apt-upgrade",
                description="Apply available package upgrades",
                argv_template=("apt-get", "upgrade", "-y", "-q"),
                dry_run_argv_template=("apt-get", "--simulate", "upgrade"),
                timeout=300.0,
            ),
        ),
        verify=(
            CommandStep(
                id="dpkg-verify",
                description="Verify no broken or half-configured packages remain",
                argv_template=("dpkg", "--audit"),
            ),
        ),
        rollback=(
            CommandStep(
                id="apt-fix-broken",
                description="Repair any interrupted package configuration",
                argv_template=("apt-get", "install", "-f", "-y", "-q"),
                timeout=120.0,
            ),
        ),
    ),
    Runbook(
        id="add-user",
        title="Create Linux user account",
        description="Add a local Linux user with a home directory; rolls back cleanly via userdel.",
        tier=Tier.PROPOSE,
        risk="medium",
        trigger="Onboarding a new operator or service account on a Linux host.",
        params=(
            ParamSpec(
                name="user",
                kind="user",
                description="new non-root Linux username",
            ),
            ParamSpec(
                name="shell",
                kind="path",
                description="login shell path (default: /bin/bash)",
                required=False,
                default="/bin/bash",
            ),
        ),
        preconditions=(
            CommandStep(
                id="user-absent",
                description="Confirm the username does not already exist",
                argv_template=("id", "-u", "{user}"),
                expect_rc=(1,),
            ),
        ),
        steps=(
            CommandStep(
                id="useradd",
                description="Create the user account and home directory",
                argv_template=("useradd", "--create-home", "--shell", "{shell}", "{user}"),
                dry_run_argv_template=("useradd", "--defaults"),
            ),
        ),
        verify=(
            CommandStep(
                id="verify-user",
                description="Confirm the new user resolves via id",
                argv_template=("id", "{user}"),
            ),
        ),
        rollback=(
            CommandStep(
                id="userdel",
                description="Remove the newly created user and home directory",
                argv_template=("userdel", "--remove", "{user}"),
            ),
        ),
    ),
    Runbook(
        id="lock-user",
        title="Lock Linux user account (offboarding)",
        description="Lock and expire a local Linux user account; fully reversible on rollback.",
        tier=Tier.PROPOSE,
        risk="medium",
        trigger="Offboarding a user or suspending a compromised/unused local account.",
        params=(
            ParamSpec(
                name="user",
                kind="user",
                description="existing non-root Linux username to lock",
            ),
        ),
        preconditions=(
            CommandStep(
                id="user-exists",
                description="Confirm the user account exists on the host",
                argv_template=("id", "{user}"),
            ),
        ),
        steps=(
            CommandStep(
                id="usermod-lock",
                description="Lock password login and expire the account",
                argv_template=("usermod", "--lock", "--expiredate", "1", "{user}"),
                dry_run_argv_template=("passwd", "--status", "{user}"),
            ),
        ),
        verify=(
            CommandStep(
                id="verify-locked",
                description="Check account lock status",
                argv_template=("passwd", "--status", "{user}"),
            ),
        ),
        rollback=(
            CommandStep(
                id="usermod-unlock",
                description="Unlock the account and clear the expiration date",
                argv_template=("usermod", "--unlock", "--expiredate", "", "{user}"),
            ),
        ),
    ),
    Runbook(
        id="dhcp-reservation",
        title="Add static DHCP reservation (UCI / dnsmasq)",
        description="Bind a MAC address to a fixed IPv4 lease on a UCI/dnsmasq router.",
        tier=Tier.PROPOSE,
        risk="medium",
        trigger="Assigning a stable IP to a server, printer, or appliance discovered on the LAN.",
        params=(
            ParamSpec(
                name="name",
                kind="slug",
                description="reservation entry slug (e.g. till_pos)",
            ),
            ParamSpec(
                name="hostname",
                kind="hostname",
                description="DNS hostname to assign to the reservation",
            ),
            ParamSpec(
                name="mac",
                kind="mac",
                description="device MAC address (e.g. aa:bb:cc:dd:ee:ff)",
            ),
            ParamSpec(
                name="ip",
                kind="ipv4",
                description="static IPv4 address to reserve",
            ),
        ),
        preconditions=(
            CommandStep(
                id="uci-dhcp-readable",
                description="Verify UCI DHCP configuration is reachable",
                argv_template=("uci", "show", "dhcp"),
            ),
        ),
        steps=(
            CommandStep(
                id="uci-set-section",
                description="Create static host section in UCI DHCP config",
                argv_template=("uci", "set", "dhcp.{name}=host"),
                dry_run_argv_template=("uci", "changes", "dhcp"),
            ),
            CommandStep(
                id="uci-set-name",
                description="Set reservation hostname",
                argv_template=("uci", "set", "dhcp.{name}.name={hostname}"),
                dry_run_argv_template=("uci", "changes", "dhcp"),
            ),
            CommandStep(
                id="uci-set-mac",
                description="Bind device MAC address",
                argv_template=("uci", "set", "dhcp.{name}.mac={mac}"),
                dry_run_argv_template=("uci", "changes", "dhcp"),
            ),
            CommandStep(
                id="uci-set-ip",
                description="Bind static IPv4 address",
                argv_template=("uci", "set", "dhcp.{name}.ip={ip}"),
                dry_run_argv_template=("uci", "changes", "dhcp"),
            ),
            CommandStep(
                id="uci-commit",
                description="Commit DHCP configuration changes",
                argv_template=("uci", "commit", "dhcp"),
                dry_run_argv_template=("uci", "changes", "dhcp"),
            ),
            CommandStep(
                id="reload-dnsmasq",
                description="Reload dnsmasq so the static lease takes effect",
                argv_template=("/etc/init.d/dnsmasq", "reload"),
                dry_run_argv_template=("dnsmasq", "--test"),
            ),
        ),
        verify=(
            CommandStep(
                id="verify-reservation",
                description="Confirm the reservation is stored in UCI DHCP config",
                argv_template=("uci", "show", "dhcp.{name}"),
            ),
        ),
        rollback=(
            CommandStep(
                id="uci-delete-section",
                description="Remove the DHCP reservation entry",
                argv_template=("uci", "delete", "dhcp.{name}"),
            ),
            CommandStep(
                id="uci-commit-rollback",
                description="Commit DHCP rollback",
                argv_template=("uci", "commit", "dhcp"),
            ),
            CommandStep(
                id="reload-dnsmasq-rollback",
                description="Reload dnsmasq after rollback",
                argv_template=("/etc/init.d/dnsmasq", "reload"),
            ),
        ),
    ),
)


def load_catalog(custom_dir: Path | None = None) -> dict[str, Runbook]:
    """Return built-in runbooks merged with any operator YAML runbooks in ``custom_dir``."""
    catalog: dict[str, Runbook] = {rb.id: rb for rb in BUILTIN_RUNBOOKS}
    if custom_dir is not None and custom_dir.is_dir():
        for path in sorted(custom_dir.glob("*.yaml")) + sorted(custom_dir.glob("*.yml")):
            rb = load_runbook_yaml(path)
            catalog[rb.id] = rb
    return catalog
