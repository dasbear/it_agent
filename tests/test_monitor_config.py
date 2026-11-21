"""Monitor thresholds: defaults, overrides, and loud failure on a bad file."""

import pytest

from it_agent.monitor.config import THRESHOLDS, MonitorConfigError, load_thresholds


def test_defaults_when_no_file(tmp_path):
    assert load_thresholds(tmp_path / "monitor.yaml") == THRESHOLDS
    assert load_thresholds(None) == THRESHOLDS


def test_empty_file_is_defaults(tmp_path):
    p = tmp_path / "monitor.yaml"
    p.write_text("")
    assert load_thresholds(p) == THRESHOLDS


def test_overrides_merge(tmp_path):
    p = tmp_path / "monitor.yaml"
    p.write_text("cert_warn_days: 45\ndisk_crit_percent: 90\n")
    th = load_thresholds(p)
    assert th.cert_warn_days == 45
    assert th.disk_crit_percent == 90
    assert th.cert_crit_days == THRESHOLDS.cert_crit_days  # untouched default


def test_malformed_yaml_is_loud(tmp_path):
    p = tmp_path / "monitor.yaml"
    p.write_text("cert_warn_days: [unclosed\n")
    with pytest.raises(MonitorConfigError):
        load_thresholds(p)


def test_non_mapping_is_loud(tmp_path):
    p = tmp_path / "monitor.yaml"
    p.write_text("- just\n- a\n- list\n")
    with pytest.raises(MonitorConfigError, match="must be a mapping"):
        load_thresholds(p)


def test_unknown_key_is_loud(tmp_path):
    p = tmp_path / "monitor.yaml"
    p.write_text("cert_warning_days: 10\n")
    with pytest.raises(MonitorConfigError, match="unknown threshold"):
        load_thresholds(p)


@pytest.mark.parametrize("value", ["true", "1.5", "'30'", "[30]"])
def test_non_integer_values_are_loud(tmp_path, value):
    p = tmp_path / "monitor.yaml"
    p.write_text(f"cert_warn_days: {value}\n")
    with pytest.raises(MonitorConfigError, match="must be an integer"):
        load_thresholds(p)


@pytest.mark.parametrize(
    "text",
    [
        "cert_warn_days: -1\n",
        "cert_warn_days: 99999\n",
        "disk_warn_percent: 0\n",
        "disk_crit_percent: 101\n",
        "dhcp_pool_warn_percent: 0\n",
        "uptime_recent_seconds: -5\n",
    ],
)
def test_out_of_range_is_loud(tmp_path, text):
    p = tmp_path / "monitor.yaml"
    p.write_text(text)
    with pytest.raises(MonitorConfigError, match="between"):
        load_thresholds(p)


def test_cert_ordering_violation_is_loud(tmp_path):
    p = tmp_path / "monitor.yaml"
    p.write_text("cert_warn_days: 10\ncert_crit_days: 20\n")
    with pytest.raises(MonitorConfigError, match="cert_crit_days"):
        load_thresholds(p)


def test_disk_ordering_violation_is_loud(tmp_path):
    p = tmp_path / "monitor.yaml"
    p.write_text("disk_warn_percent: 95\ndisk_crit_percent: 95\n")
    with pytest.raises(MonitorConfigError, match="disk_warn_percent"):
        load_thresholds(p)


# --- backup thresholds -------------------------------------------------------


def test_backup_threshold_defaults():
    assert THRESHOLDS.backup_warn_hours == 48
    assert THRESHOLDS.backup_crit_hours == 96


def test_backup_threshold_overrides_merge(tmp_path):
    p = tmp_path / "monitor.yaml"
    p.write_text("backup_warn_hours: 24\n")
    th = load_thresholds(p)
    assert th.backup_warn_hours == 24 and th.backup_crit_hours == 96


@pytest.mark.parametrize(
    "text",
    [
        "backup_warn_hours: 96\n",  # equal to crit: not below it
        "backup_warn_hours: 100\n",  # past crit
        "backup_crit_hours: 48\n",  # equal to warn
        "backup_crit_hours: 10\n",  # below warn
    ],
)
def test_backup_threshold_ordering_is_loud(tmp_path, text):
    p = tmp_path / "monitor.yaml"
    p.write_text(text)
    with pytest.raises(MonitorConfigError, match="backup_warn_hours"):
        load_thresholds(p)


@pytest.mark.parametrize("key", ["backup_warn_hours", "backup_crit_hours"])
def test_backup_threshold_out_of_range_is_loud(tmp_path, key):
    p = tmp_path / "monitor.yaml"
    p.write_text(f"{key}: 0\n")
    with pytest.raises(MonitorConfigError, match="must be between"):
        load_thresholds(p)
