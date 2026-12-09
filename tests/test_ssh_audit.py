import ssh_audit
from ssh_audit import parse_sshd_config, audit_ssh_config
import pytest


def test_parse_sshd_config():
    result = parse_sshd_config("tests/fixtures/sshd_config")
    assert isinstance(result, dict), "not a dict"
    for word in result:
        assert word.islower(), "not in lowercase"
    expected = {"permitrootlogin": "yes",
    "passwordauthentication": "yes",
    "pubkeyauthentication": "yes",
    "permitemptypasswords": "no",
    "maxauthtries": "6"
    }
    assert result == expected, "not good"


def test_audit_ssh_config():
    results = audit_ssh_config(parse_sshd_config("tests/fixtures/sshd_config"))
    assert isinstance(results, list), "not a list"
    assert len(results) == 5, "not good"
    status_by_check = {
    item["check"]: item["status"]
    for item in results
    }
    expected = {
    "permitrootlogin": "FAIL",
    "passwordauthentication": "FAIL",
    "permitemptypasswords": "PASS",
    "pubkeyauthentication": "PASS",
    "maxauthtries": "FAIL"
    }
    assert status_by_check == expected, "not good"


@pytest.mark.parametrize("value, expected", [
        ("1", "PASS"),
        ("3", "PASS"),
        ("4", "PASS"),
        ("5", "FAIL"),
        ("0", "UNKNOWN"),
        ("-1", "UNKNOWN"),
        ("abc", "UNKNOWN"),
    ])
def test_max_auth_tries_values(value, expected):
    dict = {"maxauthtries": value}
    results = audit_ssh_config(dict)
    result = next(
        item for item in results
        if item["check"] == "maxauthtries"
    )
    assert  result["status"] == expected, "not good"


@pytest.mark.parametrize("setting, value, expected", [
    ("permitrootlogin", "no", "PASS"),
    ("permitrootlogin", "yes", "FAIL"),
    ("permitrootlogin", "prohibit-password", "FAIL"),
    ("permitrootlogin", "forced-commands-only", "FAIL"),
    ("permitrootlogin", "invalid", "UNKNOWN"),
    ("passwordauthentication", "yes", "FAIL"),
    ("passwordauthentication", "no", "PASS"),
    ("passwordauthentication", "maybe", "UNKNOWN"),
    ("permitemptypasswords", "yes", "FAIL"),
    ("permitemptypasswords", "no", "PASS"),
    ("permitemptypasswords", "maybe", "UNKNOWN"),
    ("pubkeyauthentication", "yes", "PASS"),
    ("pubkeyauthentication", "no", "FAIL"),
    ("pubkeyauthentication", "maybe", "UNKNOWN"),
])
def test_ssh_boolean_settings(setting, value, expected):
    config = {setting: value}
    results = audit_ssh_config(config)
    result = next(
        item for item in results
        if item["check"] == setting
    )
    assert result["status"] == expected, "not good"


def test_missing_settings():
    results = audit_ssh_config({})
    assert isinstance(results, list), "not a list"
    assert len(results) == 5, "not good"
    assert all(
        item["status"] == "UNKNOWN"
        for item in results
    ), "not good"
    checks = [item["check"] for item in results]
    assert len(checks) == len(set(checks)), "not good"


@pytest.mark.parametrize("setting, expected", [
    ("permitrootlogin", "PASS"),
    ("passwordauthentication", "UNKNOWN"),
    ("permitemptypasswords", "UNKNOWN"),
    ("pubkeyauthentication", "UNKNOWN"),
    ("maxauthtries", "UNKNOWN"),
])
def test_partial_settings(setting, expected):
    results = audit_ssh_config({"permitrootlogin": "no"})
    result = next(
        item for item in results
        if item["check"] == setting
    )
    assert result["status"] == expected, "not good"


def test_tmp_config_file(tmp_path):
    config_file = tmp_path / "sshd_config"
    config_file.write_text("")
    config = parse_sshd_config(config_file)
    assert config == {}, "not good"


def test_invalid_config_file(tmp_path):
    config_file = tmp_path / "sshd_config"
    config_file.write_text("PermitRootLogin \nPasswordAuthentication yes")
    with pytest.raises(ValueError, match="line 1"):
        parse_sshd_config(config_file)


def test_missing_config_file(tmp_path):
    config_file = tmp_path / "sshd_config"
    with pytest.raises(FileNotFoundError):
        parse_sshd_config(config_file)


def test_duplicate_setting(tmp_path):
    config_file = tmp_path / "sshd_config"
    config_file.write_text("PermitRootLogin yes\nPermitRootLogin no")
    config = parse_sshd_config(config_file)
    assert config == {"permitrootlogin": "yes"}, "not good"


def test_include_config(tmp_path):
    main_config_file = tmp_path / "sshd_config"
    included_config_file = tmp_path / "10-security.conf"
    main_config_file.write_text(f"Include {included_config_file}\nPermitRootLogin no\nPasswordAuthentication yes")
    included_config_file.write_text("PermitRootLogin yes\nPasswordAuthentication no")
    config = parse_sshd_config(main_config_file)
    assert config == {"permitrootlogin": "yes", "passwordauthentication": "no"}, "not good"
    assert "include" not in config, "include should not be in the config"


def test_include_wildcard(tmp_path):
    main_config_file = tmp_path / "sshd_config"
    config_dir = tmp_path / "sshd_config.d"
    config_dir.mkdir()
    included_config_file1 = config_dir / "10-earlier.conf"
    included_config_file2 = config_dir / "20-later.conf"
    included_config_file1.write_text("PermitRootLogin yes\nPasswordAuthentication no")
    included_config_file2.write_text("PermitRootLogin no\nPasswordAuthentication yes")
    main_config_file.write_text(f"Include {config_dir}/*.conf\nPermitRootLogin forced-commands-only")
    config = parse_sshd_config(main_config_file)
    assert config == {"permitrootlogin": "yes", "passwordauthentication": "no"}, "not good"


def test_include_without_path(tmp_path):
    main_config_file = tmp_path / "sshd_config"
    main_config_file.write_text("Include\nPermitRootLogin no")
    with pytest.raises(ValueError, match="line 1"):
        parse_sshd_config(main_config_file)


def test_include_cycle_detected(tmp_path):
    first_config_file = tmp_path / "a.conf"
    second_config_file = tmp_path / "b.conf"
    first_config_file.write_text(f"Include {second_config_file}")
    second_config_file.write_text(f"Include {first_config_file}")
    with pytest.raises(ValueError, match="cycle"):
        parse_sshd_config(first_config_file)


def test_repeated_include_without_cycle(tmp_path):
    main_config_file = tmp_path / "sshd_config"
    first_included_file = tmp_path / "first.conf"
    second_included_file = tmp_path / "second.conf"
    shared_included_file = tmp_path / "shared.conf"
    first_included_file.write_text(f"Include {shared_included_file}")
    second_included_file.write_text(f"Include {shared_included_file}")
    shared_included_file.write_text("PermitRootLogin yes")
    main_config_file.write_text(f"Include {first_included_file}\nInclude {second_included_file}")
    config = parse_sshd_config(main_config_file)
    assert config == {"permitrootlogin": "yes"}, "not good"


def test_include_multiple_paths(tmp_path):
    main_config_file = tmp_path / "sshd_config"
    first_included_file = tmp_path / "first.conf"
    second_included_file = tmp_path / "second.conf"
    first_included_file.write_text("PermitRootLogin yes")
    second_included_file.write_text("PasswordAuthentication no")
    main_config_file.write_text(f"Include {first_included_file} {second_included_file}")
    config = parse_sshd_config(main_config_file)
    assert config == {"permitrootlogin": "yes", "passwordauthentication": "no"}, "not good"


def test_include_relative_path(tmp_path, monkeypatch):
    main_config_file = tmp_path / "sshd_config"
    included_file = tmp_path / "10-security.conf"
    included_file.write_text("PermitRootLogin no")
    main_config_file.write_text(f"Include {included_file.name}")
    monkeypatch.setattr(ssh_audit, "SSH_CONFIG_DIR", tmp_path)
    config = parse_sshd_config(main_config_file)
    assert config == {"permitrootlogin": "no"}, "not good"


def test_include_relative_wildcard(tmp_path, monkeypatch):
    main_config_file = tmp_path / "sshd_config"
    config_dir = tmp_path / "sshd_config.d"
    config_dir.mkdir()
    first_included_file = config_dir / "20-auth.conf"
    second_included_file = config_dir / "10-security.conf"
    second_included_file.write_text("PermitRootLogin no")
    first_included_file.write_text("PasswordAuthentication no")
    main_config_file.write_text(f"Include sshd_config.d/*.conf")
    monkeypatch.setattr(ssh_audit, "SSH_CONFIG_DIR", tmp_path)
    config = parse_sshd_config(main_config_file)
    assert config == {"permitrootlogin": "no", "passwordauthentication": "no"}


def test_nested_relative_include(tmp_path, monkeypatch):
    main_config_file = tmp_path / "sshd_config"
    nested_config_file = tmp_path / "nested.conf"
    config_dir = tmp_path / "sshd_config.d"
    config_dir.mkdir()
    included_config_file = config_dir / "10-security.conf"
    main_config_file.write_text("Include sshd_config.d/*.conf")
    included_config_file.write_text("Include nested.conf")
    nested_config_file.write_text("PermitRootLogin no\nPasswordAuthentication no")
    monkeypatch.setattr(ssh_audit, "SSH_CONFIG_DIR", tmp_path)
    config = parse_sshd_config(main_config_file)
    assert config == {"permitrootlogin": "no", "passwordauthentication": "no"}


def test_parser_preserves_full_value(tmp_path):
    main_config_file = tmp_path / "sshd_config"
    main_config_file.write_text("AuthorizedKeysCommand /usr/bin/local/key-helper --source local\nPermitRootLogin no")
    config = parse_sshd_config(main_config_file)
    assert config == {"authorizedkeyscommand": "/usr/bin/local/key-helper -- source local", "permitrootlogin": "no"}