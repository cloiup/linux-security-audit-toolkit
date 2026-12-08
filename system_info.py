import platform


import getpass


import socket

def collect_system_info():
    info = {
        "os": platform.system(),
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "hostname": socket.gethostname(),
        "username": getpass.getuser(),
        "python_version": platform.python_version()
    }
    return info

def display_system_info(info):
    print("=== Linux Security Audit Toolkit ===")
    print(f"\nOperating System: {info['os']}")
    print(f"Kernel Release: {info['kernel']}")
    print(f"Architecture: {info['architecture']}")
    print(f"Hostname: {info['hostname']}")
    print(f"Username: {info['username']}")
    print(f"Python Version: {info['python_version']}")

if __name__ == "__main__":
    info = collect_system_info()
    display_system_info(info)
