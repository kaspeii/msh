"""Check material eligible for Git publication. Report locations, never matched values."""
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "ghcr.io/gitleaks/gitleaks@sha256:e1b35e12a8c6fa8901f060459cfb6b2fc4c484d3afbe3b029733a3bbfab07055"
endpoint = re.compile(rb'''(?im)^\s*hostname\s*(?:=|:|\s)\s*["']?((?:[0-9]{1,3}\.){3}[0-9]{1,3})\b''')
findings = set()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def inspect(path, data, scope):
    parts = path.lower().split("/")
    if (set(parts) & {".ssh", "pairings", "known_hosts", "authorized_keys", "state.toml", ".env"}
            or parts[-1] in {"id_rsa", "id_ed25519", "id_ecdsa"}
            or parts[-1].endswith((".ppk", ".pfx", ".p12", ".pem", ".key"))):
        findings.add((scope, path, "potential credential or SSH profile"))
    if parts[0] in {"dist", "target"} or data.startswith((b"MZ", b"\x7fELF")):
        findings.add((scope, path, "build output"))
    for match in endpoint.finditer(data):
        try:
            address = ipaddress.IPv4Address(match[1].decode())
        except ValueError:
            continue
        if address.is_global:
            findings.add((scope, path, "public SSH endpoint requires review"))


def main():
    if git("rev-parse", "--is-shallow-repository").strip() == b"true":
        sys.exit("Full Git history is required")
    files = git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
    docker = ["docker", "run", "--rm", "--network", "none"]
    # Scan prospective files, including untracked additions and staged-only contents.
    with subprocess.Popen([*docker, "-i", IMAGE, "stdin", "--redact=100", "--no-banner"],
                          stdin=subprocess.PIPE) as scanner:
        for raw in set(files.split(b"\0")) - {b""}:
            path = raw.decode()
            item = ROOT / path
            if item.is_file() and not item.is_symlink():
                data = item.read_bytes()
                inspect(path, data, "working tree")
                scanner.stdin.write(data + b"\n")
        for entry in git("ls-files", "--stage", "-z").split(b"\0"):
            if entry:
                metadata, path = entry.split(b"\t", 1)
                data = git("cat-file", "blob", metadata.split()[1].decode())
                inspect(path.decode(), data, "index")
                scanner.stdin.write(data + b"\n")
        scanner.stdin.close()
        current_status = scanner.wait()
    seen = set()
    for commit in git("rev-list", "--all").splitlines():
        for entry in git("ls-tree", "-rz", commit.decode()).split(b"\0"):
            if entry and entry not in seen:
                seen.add(entry)
                metadata, path = entry.split(b"\t", 1)
                if metadata.split()[1] == b"blob":
                    inspect(path.decode(), git("cat-file", "blob", metadata.split()[2].decode()), "history")
    history = subprocess.run([*docker, "-e", "GIT_CONFIG_COUNT=1",
                              "-e", "GIT_CONFIG_KEY_0=safe.directory",
                              "-e", "GIT_CONFIG_VALUE_0=/repo", "-v", f"{ROOT}:/repo:ro", IMAGE, "git",
                              "--log-opts=--all", "--redact=100", "--no-banner", "/repo"])
    for scope, path, reason in sorted(findings):
        print(f"{scope}: {path}: {reason}")
    return int(bool(findings or current_status or history.returncode))


if __name__ == "__main__":
    sys.exit(main())
