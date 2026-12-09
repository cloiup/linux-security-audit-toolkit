import glob
from pathlib import Path


SSH_CONFIG_DIR = Path("/etc/ssh")

def parse_sshd_config(config_path, active_files=None):
    config_path = Path(config_path)
    config_path = config_path.resolve()
    if active_files is None:
        active_files = set()
    if config_path in active_files:
        raise ValueError(f"Detected cycle {config_path}")
    active_files.add(config_path)
    try:
        with open(config_path,"r") as file:
            config = {}
            for index, line in enumerate(file, start=1):
                line = line.strip()
                parts = line.split()
                if line.startswith("#") or line == "":
                    continue
                elif parts[0].lower() == "include":
                    if len(parts) < 2:
                        raise ValueError(f"Include directive is missing a path: line {index}")
                    for part in parts[1:]:
                        part = Path(part)
                        if not part.is_absolute():
                            part = Path(SSH_CONFIG_DIR) / part
                        part = str(part)
                        files = glob.glob(part)
                        sorted_files = sorted(files)
                        for include_file in sorted_files:
                            include_path = include_file
                            included_config = parse_sshd_config(include_path, active_files)
                            for key, value in included_config.items():
                                if key not in config:
                                    config[key] = value
                elif len(parts) < 2:
                    raise ValueError(f"Invalid configuration file: line {index} is not a valid configuration line")
                elif parts[0].lower() in config:
                    continue
                else:
                    config[parts[0].lower()] = parts[1]
    finally:
        active_files.remove(config_path)

    return config


def audit_ssh_config(config):
    audited = []
    settings = {"permitrootlogin": "HIGH", "passwordauthentication": "MEDIUM", "permitemptypasswords": "CRITICAL", "pubkeyauthentication": "INFO", "maxauthtries": "LOW"}
    for setting in settings:
        if setting not in config:
            audited.append({"check": setting, "severity": settings[setting], "status": "UNKNOWN", "message": f"{setting} is not set"})
            continue
        if setting == "permitrootlogin":
            allowed_values = ["yes", "no", "prohibit-password", "forced-commands-only"]
            if config[setting] not in allowed_values:
                audited.append({"check": setting, "severity": settings[setting], "status": "UNKNOWN", "message": f"PermitRootLogin is set to {config[setting]}, which is not a valid value"})
                continue
            if config[setting] == "no":
                audited.append({"check": setting, "severity": settings[setting], "status": "PASS", "message": "Root login is not permitted"})
            else:
                audited.append({"check": setting, "severity": settings[setting], "status": "FAIL", "message": "Root login is permitted"})
        elif setting == "passwordauthentication":
            if config[setting] == "yes":
                audited.append({"check": setting, "severity": settings[setting], "status": "FAIL", "message": "Password authentication is enabled"})
            elif config[setting] == "no":        
                audited.append({"check": setting, "severity": settings[setting], "status": "PASS", "message": "Password authentication is disabled"})
            else:
                audited.append({"check": setting, "severity": settings[setting], "status": "UNKNOWN", "message": f"Password authentication is set to {config[setting]}, which is not a valid value"})
        elif setting == "permitemptypasswords":
            if config[setting] == "yes":
                audited.append({"check": setting, "severity": settings[setting], "status": "FAIL", "message": "Empty passwords are permitted"})
            elif config[setting] == "no":
                audited.append({"check": setting, "severity": settings[setting], "status": "PASS", "message": "Empty passwords are not permitted"})
            else:
                audited.append({"check": setting, "severity": settings[setting], "status": "UNKNOWN", "message": f"PermitEmptyPasswords is set to {config[setting]}, which is not a valid value"})
        elif setting == "pubkeyauthentication":
            if config[setting] == "yes":
                audited.append({"check": setting, "severity": settings[setting], "status": "PASS", "message": "Public key authentication is enabled"})
            elif config[setting] == "no":
                audited.append({"check": setting, "severity": settings[setting], "status": "FAIL", "message": "Public key authentication is disabled"})
            else:
                audited.append({"check": setting, "severity": settings[setting], "status": "UNKNOWN", "message": f"PubkeyAuthentication is set to {config[setting]}, which is not a valid value"})
        elif setting == "maxauthtries":
            try:
                max_auth_tries = int(config[setting])
                if max_auth_tries > 4:
                    audited.append({"check": setting, "severity": settings[setting], "status": "FAIL", "message": f"MaxAuthTries is set to {max_auth_tries}, which is too high"})
                elif max_auth_tries > 0 and max_auth_tries <= 4:
                    audited.append({"check": setting, "severity": settings[setting], "status": "PASS", "message": f"MaxAuthTries is set to {max_auth_tries}, which is acceptable"})
                else:
                    audited.append({"check": setting, "severity": settings[setting], "status": "UNKNOWN", "message": f"MaxAuthTries is set to {max_auth_tries}, which is not a valid value"})
            except ValueError:
                audited.append({"check": setting, "severity": settings[setting], "status": "UNKNOWN", "message": f"MaxAuthTries is set to {config[setting]}, which is not a valid integer"})
    return audited


if __name__ == "__main__":
    print(audit_ssh_config(parse_sshd_config("tests/fixtures/sshd_config")))
