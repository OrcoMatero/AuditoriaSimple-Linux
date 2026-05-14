from __future__ import annotations

from pathlib import Path
import os

from linux_audit.utils.common import read_file, run_command


def collect_sudo_users() -> dict:
    passwd = read_file("/etc/passwd").get("content", "")
    group = read_file("/etc/group").get("content", "")
    sudo_groups = {}
    for line in group.splitlines():
        if line.startswith(("sudo:", "wheel:")):
            parts = line.split(":")
            if len(parts) >= 4:
                sudo_groups[parts[0]] = [u for u in parts[3].split(",") if u]
    uid0_users = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == "0":
            uid0_users.append(parts[0])
    return {"sudo_or_wheel_groups": sudo_groups, "uid0_users": uid0_users}


def collect_cron(is_root: bool = False) -> dict:
    cron_files = {
        "/etc/crontab": read_file("/etc/crontab"),
        "/etc/cron.d": run_command(["sh", "-c", "ls -la /etc/cron.d 2>/dev/null"]),
        "/var/spool/cron": run_command(["sh", "-c", "ls -la /var/spool/cron 2>/dev/null"], require_root=True, is_root=is_root),
    }
    return {
        "system_cron": cron_files,
        "current_user_crontab": run_command(["crontab", "-l"]),
    }


def collect_system_config(is_root: bool = False) -> dict:
    return {
        "hostnamectl": run_command(["hostnamectl"]),
        "passwd": read_file("/etc/passwd"),
        "group": read_file("/etc/group"),
        "sudoers": read_file("/etc/sudoers", require_root=True, is_root=is_root),
        "sudoers_d": run_command(["sh", "-c", "ls -la /etc/sudoers.d 2>/dev/null"], require_root=True, is_root=is_root),
        "sudo_users": collect_sudo_users(),
        "environment": {
            "PATH": os.environ.get("PATH"),
            "SHELL": os.environ.get("SHELL"),
            "USER": os.environ.get("USER"),
            "HOME": os.environ.get("HOME"),
            "XDG_SESSION_TYPE": os.environ.get("XDG_SESSION_TYPE"),
            "DESKTOP_SESSION": os.environ.get("DESKTOP_SESSION"),
        },
        "cron": collect_cron(is_root=is_root),
        "mounts": run_command(["mount"]),
        "fstab": read_file("/etc/fstab"),
        "ssh_config": read_file("/etc/ssh/sshd_config"),
        "hosts": read_file("/etc/hosts"),
        "hostname": read_file("/etc/hostname"),
        "ufw": run_command(["ufw", "status", "verbose"], require_root=True, is_root=is_root),
        "firewalld": run_command(["firewall-cmd", "--state"]),
        "iptables": run_command(["iptables", "-S"], require_root=True, is_root=is_root),
        "nftables": run_command(["nft", "list", "ruleset"], require_root=True, is_root=is_root),
        "critical_permissions": {
            "/etc/passwd": run_command(["stat", "-c", "%a %U %G %n", "/etc/passwd"]),
            "/etc/shadow": run_command(["stat", "-c", "%a %U %G %n", "/etc/shadow"], require_root=True, is_root=is_root),
            "/etc/sudoers": run_command(["stat", "-c", "%a %U %G %n", "/etc/sudoers"], require_root=True, is_root=is_root),
            "/etc/ssh/sshd_config": run_command(["stat", "-c", "%a %U %G %n", "/etc/ssh/sshd_config"]),
        },
    }
