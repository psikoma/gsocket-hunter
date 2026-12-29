#!/usr/bin/env python3
"""
gsocket-hunter.py - Detect GSocket (gs-netcat) backdoor persistence on Linux hosts.

Modes:
  Local scan (default)      sudo python3 gsocket-hunter.py
  Custom output prefix      sudo python3 gsocket-hunter.py --out reports/host-a
  Offline evidence tree     python3 gsocket-hunter.py --root /mnt/evidence
  Passive PCAP analysis     python3 gsocket-hunter.py --pcap capture.pcap
  Auditd provenance scan    python3 gsocket-hunter.py --audit-log /var/log/audit/audit.log
  eBPF runtime ingest       python3 gsocket-hunter.py --ebpf-log ebpf-events.jsonl
  Emit bpftrace probes      python3 gsocket-hunter.py --emit-ebpf
  Remote key-file probe     python3 gsocket-hunter.py --url https://target
                            python3 gsocket-hunter.py --remote urls.txt
  Report to cloud           sudo python3 gsocket-hunter.py --report https://cloud.example \
                              --api-key gh_live_...   (or GSH_API_KEY env var)

Every scan writes .json, .md, and .html reports by default (default prefix:
reports/gsocket-report; override with --out or disable with --no-reports).

Scoring model adapted from Egnworks' public detection engineering proposal
(50 = investigate, 80 = probable unauthorized GSocket access), expanded with
host, binary, provenance, eBPF, and encrypted-flow detection methods drawn from
recent security literature on arXiv (see README.md for references).

Safety rules baked in:
  - Never reads or prints values of GS_* environment variables (names only).
  - Never attempts to use or validate a recovered shared secret against GSRN.
  - Never executes or modifies anything; read-only evidence collection.
  - Remote mode enforces http/https GET-only requests.
  - Report payloads carry paths, hashes and metadata only — never file contents.

Exit codes: 0 = no significant findings, 1 = investigate, 2 = probable backdoor,
            3 = remote confirmed exposure, 4 = report submission failed.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import html
import ipaddress
import json
import math
import os
import re
import socket
import statistics
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

VERSION = "2.0.0"

# ── Infrastructure & protocol signatures ───────────────────

RELAY_BASE_DOMAINS = ["gs.thc.org", "gsocket.io", "gsocket.ai", "gsgg.b-cdn.net"]
GSRN_SUBDOMAIN_POOL = [f"{chr(c)}.gs.thc.org" for c in range(ord("a"), ord("z") + 1)]
RELAY_DOMAINS = RELAY_BASE_DOMAINS + GSRN_SUBDOMAIN_POOL
RELAY_DOMAIN_SUFFIXES = (".gs.thc.org", ".gsocket.io", ".gsocket.ai", "gsgg.b-cdn.net")

GSRN_DEFAULT_PORTS = {7350}
RELAY_EGRESS_PORTS = {443, 7350}
TOR_SOCKS_PORTS = {9050, 9150}

# RFC 5054 TLS-SRP cipher suites (0xC01A..0xC022) and SRP extension (12)
TLS_SRP_CIPHERS = {
    0xC01A: "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
    0xC01B: "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC01C: "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
    0xC01D: "TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
    0xC01E: "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
    0xC01F: "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",
    0xC020: "TLS_SRP_SHA_WITH_AES_256_CBC_SHA",
    0xC021: "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",
    0xC022: "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",
}
TLS_EXT_SRP = 0x000C
TLS_GREASE_VALUES = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

# RFC 5054 Appendix A.5 4096-bit SRP safe prime N prefix bytes
RFC5054_SRP_4096_PREFIX = bytes.fromhex("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B")

# High-confidence strings compiled into gs-netcat / gsocket binaries
# (expanded from Elastic's Multi_Hacktool_Gsocket YARA rule)
BINARY_MARKERS = [
    b"GSOCKET_SECRET",
    b"GS_HIJACK_PORTS",
    b"GSOCKET_NO_GREETINGS",
    b"GS-NETCAT(1)",
    b"gs-netcat",
    b"GSOCKET_ARGS",
    b"GS_HIDDEN_NAME",
    b"gsocket_dso",
    b"gsocket_uchroot_dso",
]

# Secondary capability markers for stripped/recompiled binaries (arXiv:2205.12713 / 2604.22639)
SRP_CAPABILITY_MARKERS = [
    b"SRP-AES-256-CBC-SHA",
    b"SRP-AES-128-CBC-SHA",
    b"SRP-3DES-EDE-CBC-SHA",
    b"SSL_CTX_set_srp_",
    b"SRP_VBASE",
    b"gs.thc.org",
    b"gsocket.io",
]
PTY_CAPABILITY_MARKERS = [b"/dev/ptmx", b"openpty", b"forkpty", b"grantpt"]
MASQ_CAPABILITY_MARKERS = [b"prctl"]
PACKER_MARKERS = [b"UPX!", b"UPX0", b"UPX1", b"UPX2"]

# Known deployment filenames observed in real intrusions (Elastic, Sansec, JPCERT/CC, SANS)
KNOWN_FILENAMES = {
    "defunct",
    "npm-cli",
    "gs-netcat",
    "gsocket",
    "gs-sftp",
    "gs-mount",
    "systemd-remount-d",
}

GS_ENV_NAMES = {
    "GS_ARGS",
    "GS_HOST",
    "GS_PORT",
    "GS_SOX",
    "GS_NETCAT",
    "GS_NOCERTCHECK",
    "GS_DNS_DOMAIN",
    "GSOCKET_ARGS",
    "GSOCKET_DOMAIN",
    "GSOCKET_HOST",
    "GSOCKET_PORT",
    "GSOCKET_SECRET",
    "GS_HIDDEN_NAME",
    "GS_TG_TOKEN",
    "GS_TG_CHATID",
}

BRACKETED = re.compile(r"^\[[^\]]+\]$")

# Tiered persistence markers to avoid benign false positives (e.g. a lone /dev/shm mention)
PERSISTENCE_HIGH_MARKERS = [
    "gsocket",
    "gs-netcat",
    "gs-sftp",
    "gs-mount",
    "GSOCKET",
    "GS_ARGS",
    "GS_HIDDEN_NAME",
    "GS_HOST",
    "gs.thc.org",
    "gsocket.io",
    "gsocket.ai",
    "gsgg.b-cdn.net",
    "systemd-remount-d",
    "defunct.dat",
    "npm-cli.dat",
    ".gs-",
]
PERSISTENCE_WEAK_MARKERS = [
    "/dev/shm",
    "exec -a",
    "defunct",
    "npm-cli",
    "LD_PRELOAD",
    "gsn_ora",
]
PERSISTENCE_SUSPICIOUS_PATTERNS = [
    (re.compile(r"exec\s+-a\s+['\"]?\[[^\]]+\]"), "exec -a kernel-thread masquerade"),
    (
        re.compile(r"exec\s+-a\s+\S+\s+(?:/tmp/|/dev/shm/|/var/tmp/|/run/|/home/|/root/|\$HOME/)"),
        "exec -a launching binary from writable/home path",
    ),
    (
        re.compile(r"(?:curl|wget|fetch)[^\n]*(?:gsocket\.io|gsocket\.ai|gs\.thc\.org|gsgg\.b-cdn\.net)"),
        "remote GSocket deploy/fetch command",
    ),
    (
        re.compile(r"LD_PRELOAD\s*=\s*['\"]?[^\s'\"]*(?:gsocket|/tmp/|/dev/shm/|/var/tmp/|\.)"),
        "suspicious LD_PRELOAD injection",
    ),
]
EXEC_PATH_RE = re.compile(
    r"(?:ExecStart|ExecStartPre|ExecReload)\s*=\s*[-+@!:]*\s*([^\s;\"']+)|"
    r"(?:^|\s)((?:/tmp|/dev/shm|/var/tmp|/run|/usr/bin|/home/[^/\s]+|/root)/[^\s;'\"|&]+)"
)

REMOTE_PROBE_PATHS = [
    "defunct.dat",
    ".config/htop/defunct.dat",
    ".config/htop/defunct",
    "npm-cli.dat",
    ".config/dbus/defunct",
    ".gs-0",
    ".gs-1000",
    ".ssh/putty",
    "qfile",
    ".ssh/id_rsa.gs",
]

# Process masquerading allowlists & daemon impersonation targets
SYSTEM_BIN_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/lib/",
    "/lib64/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
)
SUSPICIOUS_PATH_PREFIXES = (
    "/tmp/",
    "/dev/shm/",
    "/var/tmp/",
    "/run/",
    "/var/www/",
    "/srv/",
    "/home/",
    "/root/",
)
MASQ_TARGET_DAEMONS = {
    "sshd",
    "systemd",
    "systemd-journald",
    "systemd-udevd",
    "systemd-logind",
    "systemd-resolved",
    "dbus-daemon",
    "udevd",
    "rsyslogd",
    "cron",
    "crond",
    "atd",
    "auditd",
    "httpd",
    "nginx",
    "apache2",
    "kworker",
    "ksoftirqd",
    "migration",
    "watchdog",
    "bioset",
    "kdevtmpfs",
    "kdevtmpfsi",
    "rcu_sched",
    "irqbalance",
    "polkitd",
    "agetty",
    "mingetty",
}
LEGIT_MULTICALL_EXES = {
    "busybox",
    "toybox",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "java",
    "bash",
    "sh",
    "dash",
    "zsh",
    "fish",
    "ash",
    "csh",
    "tcsh",
    "login",
    "su",
    "sudo",
    "systemd",
    "sshd",
    "nginx",
    "apache2",
    "httpd",
    "postgres",
    "php-fpm",
    "gunicorn",
    "uwsgi",
    "supervisord",
    "tmux",
    "screen",
    "dockerd",
    "containerd",
    "runc",
    "kubelet",
    "udevadm",
    "systemctl",
    "kmod",
}
LEGIT_PTY_OR_SHELL_EXES = {
    "sshd",
    "tmux",
    "screen",
    "xterm",
    "gnome-terminal-server",
    "konsole",
    "alacritty",
    "kitty",
    "login",
    "agetty",
    "getty",
    "script",
    "sudo",
    "su",
    "docker",
    "containerd-shim",
    "containerd-shim-runc-v2",
    "conmon",
}
SERVICE_ACCOUNT_NAMES = {
    "www-data",
    "nginx",
    "apache",
    "http",
    "httpd",
    "postgres",
    "mysql",
    "mariadb",
    "redis",
    "mongodb",
    "nobody",
    "daemon",
    "caddy",
    "tomcat",
}

# GSocket secret key-file pattern for tighter remote HTTP probing
KEY_TOKEN_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,128}$")


# ── Low-level helpers ──────────────────────────────────────

def root_join(root: Path, rel: str) -> Path:
    """Safely join a POSIX-style path relative to root (works across OSes)."""
    parts = [p for p in rel.strip("/").split("/") if p]
    return root.joinpath(*parts) if parts else root


def posix_display_path(path: Path, root: Path) -> str:
    """Normalize display path relative to root when scanning an offline tree."""
    if root != Path("/"):
        try:
            rel = path.relative_to(root)
            return "/" + rel.as_posix()
        except ValueError:
            pass
    return path.as_posix()


def is_live_linux(root: Path) -> bool:
    return root == Path("/") and os.name == "posix" and Path("/proc").is_dir()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while chunk := fh.read(1 << 20):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return ""


def read_bytes(path: Path, limit: int = 1 << 20) -> bytes:
    try:
        with path.open("rb") as fh:
            return fh.read(limit)
    except OSError:
        return b""


def read_text(path: Path, limit: int = 1 << 20) -> str:
    return read_bytes(path, limit).decode("utf-8", errors="replace")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def file_finding(path: Path, note: str, root: Path = Path("/")) -> dict[str, Any]:
    display = posix_display_path(path, root)
    try:
        st = path.stat()
        return {
            "path": display,
            "fs_path": str(path),
            "note": note,
            "size": st.st_size,
            "mode": oct(st.st_mode & 0o777),
            "sha256": sha256_file(path),
        }
    except OSError:
        return {"path": display, "fs_path": str(path), "note": note, "error": "stat failed"}


def normalize_token(raw: str) -> str:
    """Extract comparable process token from argv0 (handles leading '-' login shells and ': args')."""
    if not raw:
        return ""
    tok = raw.strip().split()[0]
    tok = tok.rstrip(":")
    tok = tok.lstrip("-")
    tok = tok.rsplit("/", 1)[-1]
    return tok


def is_multicall_or_interpreter(exe_base: str) -> bool:
    low = exe_base.lower()
    if low in LEGIT_MULTICALL_EXES:
        return True
    for prefix in ("python", "perl", "ruby", "php", "node", "java", "lua"):
        if low.startswith(prefix):
            return True
    return False


# ── ELF structural, packer & capability analysis ───────────
# Grounded in arXiv:2512.15414 (packed malware), arXiv:2604.22639 (adversarial ELF),
# and arXiv:2205.12713 (stripped binary similarity / capability signals).

def parse_elf_metadata(data: bytes) -> dict[str, Any]:
    meta: dict[str, Any] = {
        "is_elf": False,
        "bits": None,
        "stripped": False,
        "entropy": 0.0,
        "max_section_entropy": 0.0,
        "section_count": 0,
        "packer_markers": [],
        "packed_suspected": False,
    }
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return meta
    meta["is_elf"] = True
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">" if ei_data == 2 else "<"
    meta["bits"] = 32 if ei_class == 1 else 64 if ei_class == 2 else None

    overall_ent = round(shannon_entropy(data[: 2 << 20]), 3)
    meta["entropy"] = overall_ent

    # Parse section headers to check stripping and per-section entropy
    has_symtab = False
    max_sec_ent = overall_ent
    shnum = 0
    try:
        if ei_class == 2 and len(data) >= 64:
            e_shoff = struct.unpack_from(endian + "Q", data, 40)[0]
            e_shentsize, shnum = struct.unpack_from(endian + "HH", data, 58)
            for i in range(min(shnum, 128)):
                off = e_shoff + i * e_shentsize
                if e_shoff == 0 or off + 40 > len(data):
                    break
                sh_type = struct.unpack_from(endian + "I", data, off + 4)[0]
                sh_offset, sh_size = struct.unpack_from(endian + "QQ", data, off + 24)
                if sh_type == 2:  # SHT_SYMTAB
                    has_symtab = True
                if sh_type == 1 and sh_size >= 4096 and sh_offset + sh_size <= len(data):  # SHT_PROGBITS
                    sec_ent = shannon_entropy(data[sh_offset : sh_offset + min(sh_size, 512 << 10)])
                    if sec_ent > max_sec_ent:
                        max_sec_ent = round(sec_ent, 3)
        elif ei_class == 1 and len(data) >= 52:
            e_shoff = struct.unpack_from(endian + "I", data, 32)[0]
            e_shentsize, shnum = struct.unpack_from(endian + "HH", data, 46)
            for i in range(min(shnum, 128)):
                off = e_shoff + i * e_shentsize
                if e_shoff == 0 or off + 24 > len(data):
                    break
                sh_type = struct.unpack_from(endian + "I", data, off + 4)[0]
                sh_offset, sh_size = struct.unpack_from(endian + "II", data, off + 16)
                if sh_type == 2:
                    has_symtab = True
                if sh_type == 1 and sh_size >= 4096 and sh_offset + sh_size <= len(data):
                    sec_ent = shannon_entropy(data[sh_offset : sh_offset + min(sh_size, 512 << 10)])
                    if sec_ent > max_sec_ent:
                        max_sec_ent = round(sec_ent, 3)
    except struct.error:
        pass

    meta["section_count"] = shnum
    meta["stripped"] = not has_symtab
    meta["max_section_entropy"] = round(max_sec_ent, 3)

    packers = [m.decode("ascii", "replace") for m in PACKER_MARKERS if m in data]
    meta["packer_markers"] = packers
    # UPX or stripped/sectionless ELF with very high entropy (>= 7.25 bits/byte)
    if packers or (overall_ent >= 7.25 and (shnum <= 4 or meta["stripped"]) and len(data) >= 16384):
        meta["packed_suspected"] = True
    return meta


def analyze_binary_bytes(data: bytes) -> dict[str, Any]:
    res = parse_elf_metadata(data)
    if not data:
        return res

    gs_hits = [m.decode("ascii", "replace") for m in BINARY_MARKERS if m in data]
    if gs_hits:
        res["gsocket_strings"] = gs_hits

    srp_hits = [m.decode("ascii", "replace") for m in SRP_CAPABILITY_MARKERS if m in data]
    if RFC5054_SRP_4096_PREFIX in data:
        srp_hits.append("RFC5054_SRP_4096_PRIME")
    pty_hits = [m.decode("ascii", "replace") for m in PTY_CAPABILITY_MARKERS if m in data]
    masq_hits = [m.decode("ascii", "replace") for m in MASQ_CAPABILITY_MARKERS if m in data]

    if srp_hits and (pty_hits or masq_hits):
        res["capability_cluster"] = {
            "srp": srp_hits,
            "pty": pty_hits,
            "masq": masq_hits,
        }
    return res


def scan_binary_markers(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for f in findings:
        fs_path = Path(f.get("fs_path") or f["path"])
        data = read_bytes(fs_path, 8 << 20)
        if not data:
            continue
        analysis = analyze_binary_bytes(data)
        f["is_elf"] = analysis["is_elf"]
        if analysis["is_elf"]:
            f["elf_entropy"] = analysis["entropy"]
            f["elf_stripped"] = analysis["stripped"]
        if analysis.get("gsocket_strings"):
            f["gsocket_strings"] = analysis["gsocket_strings"]
        if analysis.get("capability_cluster"):
            f["capability_cluster"] = analysis["capability_cluster"]
        if analysis.get("packed_suspected"):
            f["packed_suspected"] = True
            if analysis.get("packer_markers"):
                f["packer_markers"] = analysis["packer_markers"]
    return findings


def _safe_is_file(p: Path) -> bool:
    try:
        return p.is_file()
    except OSError:
        return False


def _safe_is_dir(p: Path) -> bool:
    try:
        return p.is_dir()
    except OSError:
        return False


def _safe_iterdir(d: Path) -> list[Path]:
    try:
        return list(d.iterdir())
    except OSError:
        return []


def _safe_glob(d: Path, pattern: str) -> list[Path]:
    try:
        return list(d.glob(pattern))
    except OSError:
        return []


def _safe_rglob(d: Path, pattern: str) -> list[Path]:
    results: list[Path] = []
    try:
        for cur_root, _dirs, files in os.walk(d, onerror=lambda _e: None):
            cur = Path(cur_root)
            for name in files:
                p = cur / name
                if pattern == "*" or name == pattern or p.match(pattern):
                    results.append(p)
    except OSError:
        pass
    return results


# ── File artifacts & renamed-binary staging scan ───────────

def scan_file_artifacts(root: Path, homes: list[Path]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add_finding(p: Path, note: str) -> None:
        try:
            key = str(p.resolve()) if p.exists() else str(p)
        except OSError:
            key = str(p)
        if key in seen:
            return
        seen.add(key)
        findings.append(file_finding(p, note, root=root))

    known_paths = [
        "/usr/bin/defunct",
        "/usr/bin/systemd-remount-d",
        "/tmp/systemd-remount-d",
        "/tmp/.gsn_ora",
    ]
    for rel in known_paths:
        p = root_join(root, rel)
        if _safe_is_file(p):
            add_finding(p, "known GSocket deployment filename")

    globs = ["/dev/shm/.gs-*", "/tmp/.gs-*", "/run/.gs-*", "/var/tmp/.gs-*"]
    for pattern in globs:
        parent_rel, glob_pat = pattern.rsplit("/", 1)
        parent = root_join(root, parent_rel)
        if not _safe_is_dir(parent):
            continue
        for p in _safe_glob(parent, glob_pat):
            if _safe_is_file(p):
                add_finding(p, "hidden .gs-* staging path")
            elif _safe_is_dir(p):
                for child in _safe_rglob(p, "*"):
                    if _safe_is_file(child):
                        add_finding(child, f"inside hidden staging dir {p.name}")

    # Web roots: staged key files under web-accessible trees
    for webroot_rel, marker in [("/var/www", "web root"), ("/srv", "srv")]:
        webroot = root_join(root, webroot_rel)
        if _safe_is_dir(webroot):
            for name in ["defunct.dat", "npm-cli.dat", "qfile"]:
                for p in _safe_rglob(webroot, name):
                    if _safe_is_file(p):
                        add_finding(p, f"key file inside {marker}")

    # User-home disguises (FIX: legitimate PEM ~/.ssh/id_rsa is NOT flagged)
    for home in homes:
        for rel in [
            ".config/htop/defunct",
            ".config/htop/defunct.dat",
            ".config/dbus/defunct",
            ".config/dbus/defunct.dat",
            ".ssh/putty",
            ".ssh/id_rsa.gs",
            ".ssh/id_rsa",
        ]:
            p = root_join(home, rel)
            if not _safe_is_file(p):
                continue
            if rel == ".ssh/id_rsa":
                data = read_bytes(p, 4096)
                if data and not data.lstrip().startswith(b"-----BEGIN"):
                    add_finding(p, "fake SSH key: not PEM text (possible disguised binary/secret)")
            else:
                add_finding(p, "known disguised GSocket artifact path")

    # Scan common writable staging directories for arbitrarily renamed GSocket/packed ELFs
    # (closes the gap where renaming gs-netcat bypassed scan_binary_markers)
    staging_dirs: list[tuple[Path, int]] = [
        (root_join(root, "/dev/shm"), 2),
        (root_join(root, "/tmp"), 2),
        (root_join(root, "/var/tmp"), 2),
    ]
    for home in homes:
        staging_dirs.append((root_join(home, ".config"), 2))
        staging_dirs.append((root_join(home, ".local/bin"), 1))

    scanned_candidates = 0
    max_candidates = 300
    for base_dir, max_depth in staging_dirs:
        if not _safe_is_dir(base_dir):
            continue
        base_parts = len(base_dir.parts)
        for cur_root, dirs, files in os.walk(base_dir, onerror=lambda _e: None):
            cur_path = Path(cur_root)
            depth = len(cur_path.parts) - base_parts
            if depth >= max_depth:
                dirs[:] = []
            for fname in files:
                if scanned_candidates >= max_candidates:
                    break
                p = cur_path / fname
                try:
                    key = str(p.resolve()) if p.exists() else str(p)
                    if key in seen or p.is_symlink():
                        continue
                    st = p.stat()
                    if st.st_size < 4096 or st.st_size > (25 << 20):
                        continue
                except OSError:
                    continue
                magic = read_bytes(p, 4)
                if magic != b"\x7fELF":
                    continue
                scanned_candidates += 1
                analysis = analyze_binary_bytes(read_bytes(p, 8 << 20))
                if analysis.get("gsocket_strings"):
                    add_finding(p, "renamed GSocket ELF binary in staging/user path")
                elif analysis.get("capability_cluster"):
                    add_finding(p, "stripped ELF with SRP+PTY/prctl GSocket capability cluster")
                elif analysis.get("packed_suspected") and (
                    fname.startswith(".")
                    or posix_display_path(p, root).startswith(("/dev/shm/", "/tmp/", "/var/tmp/"))
                ):
                    add_finding(p, "packed/high-entropy ELF in writable staging path")

    return findings


# ── Persistence surfaces ───────────────────────────────────

def _match_persistence_text(text: str) -> tuple[list[str], list[str], list[str]]:
    high = [m for m in PERSISTENCE_HIGH_MARKERS if m in text]
    weak = [m for m in PERSISTENCE_WEAK_MARKERS if m in text]
    pat_hits = [label for rx, label in PERSISTENCE_SUSPICIOUS_PATTERNS if rx.search(text)]
    return high, weak, pat_hits


def _extract_referenced_paths(text: str) -> list[str]:
    refs: list[str] = []
    for m in EXEC_PATH_RE.finditer(text):
        cand = m.group(1) or m.group(2)
        if cand and cand.startswith("/") and cand not in refs:
            refs.append(cand)
    return refs


def scan_persistence(root: Path, homes: list[Path]) -> tuple[list[dict[str, Any]], list[str]]:
    hits: list[dict[str, Any]] = []
    referenced_binaries: list[str] = []

    # FIX: prefix all system files with root so --root offline trees work properly
    targets: list[Path] = [
        root_join(root, rel)
        for rel in [
            "/etc/crontab",
            "/etc/rc.local",
            "/etc/anacrontab",
            "/etc/profile",
            "/etc/bash.bashrc",
        ]
    ]
    for cron_dir in [
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/etc/profile.d",
        "/etc/init.d",
        "/var/spool/cron/crontabs",
        "/var/spool/cron",
    ]:
        d = root_join(root, cron_dir)
        if _safe_is_dir(d):
            targets += [p for p in _safe_iterdir(d) if _safe_is_file(p)]

    unit_dirs = ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"]
    unit_files: list[Path] = []
    for ud in unit_dirs:
        d = root_join(root, ud)
        if _safe_is_dir(d):
            unit_files += [
                p
                for p in _safe_rglob(d, "*")
                if _safe_is_file(p)
                and (p.suffix in (".service", ".timer") or (p.suffix == ".conf" and ".service.d" in p.as_posix()))
            ]

    for home in homes:
        for rel in [".profile", ".bashrc", ".zshrc", ".bash_profile", ".ssh/rc", ".ssh/authorized_keys"]:
            p = root_join(home, rel)
            if _safe_is_file(p):
                targets.append(p)
        udir = root_join(home, ".config/systemd/user")
        if _safe_is_dir(udir):
            unit_files += [
                p
                for p in _safe_rglob(udir, "*")
                if _safe_is_file(p)
                and (p.suffix in (".service", ".timer") or (p.suffix == ".conf" and ".service.d" in p.as_posix()))
            ]
        autostart = root_join(home, ".config/autostart")
        if _safe_is_dir(autostart):
            targets += [p for p in _safe_glob(autostart, "*.desktop") if _safe_is_file(p)]

    # Dedicated check: /etc/ld.so.preload (GSocket wrapper & userland rootkit vector)
    ld_preload = root_join(root, "/etc/ld.so.preload")
    if _safe_is_file(ld_preload):
        entries = [
            line.strip()
            for line in read_text(ld_preload).splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        if entries:
            susp = [
                e
                for e in entries
                if "gsocket" in e.lower()
                or e.startswith(SUSPICIOUS_PATH_PREFIXES)
                or not e.startswith(SYSTEM_BIN_PREFIXES)
            ]
            hits.append(
                {
                    "surface": "ld_preload",
                    "path": posix_display_path(ld_preload, root),
                    "confidence": "high" if susp else "medium",
                    "markers": [f"ld.so.preload entry: {e}" for e in entries[:8]],
                    "referenced_paths": entries,
                }
            )
            referenced_binaries.extend(e for e in entries if e.startswith("/"))

    seen_targets: set[str] = set()
    for p in targets:
        if not _safe_is_file(p):
            continue
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key in seen_targets:
            continue
        seen_targets.add(key)
        text = read_text(p)
        high, weak, pat_hits = _match_persistence_text(text)
        # Require either a high-confidence marker, a suspicious regex pattern, or >=2 weak markers
        if high or pat_hits or len(weak) >= 2:
            refs = _extract_referenced_paths(text)
            referenced_binaries.extend(refs)
            hits.append(
                {
                    "surface": "cron/profile/rc",
                    "path": posix_display_path(p, root),
                    "confidence": "high" if (high or pat_hits) else "medium",
                    "markers": high + pat_hits + weak,
                    "referenced_paths": refs,
                }
            )

    seen_units: set[str] = set()
    for p in unit_files:
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key in seen_units:
            continue
        seen_units.add(key)
        name_hit = p.stem in KNOWN_FILENAMES
        text = read_text(p)
        high, weak, pat_hits = _match_persistence_text(text)
        if name_hit or high or pat_hits or len(weak) >= 2:
            refs = _extract_referenced_paths(text)
            referenced_binaries.extend(refs)
            hits.append(
                {
                    "surface": "systemd",
                    "path": posix_display_path(p, root),
                    "confidence": "high" if (name_hit or high or pat_hits) else "medium",
                    "markers": (["unit name: " + p.name] if name_hit else []) + high + pat_hits + weak,
                    "referenced_paths": refs,
                }
            )

    return hits, list(dict.fromkeys(referenced_binaries))


# ── Pure-Python /proc/net/tcp{,6} & socket-inode mapping ───

def _decode_proc_ipv4(hex_ip: str) -> str:
    try:
        raw = bytes.fromhex(hex_ip)
        return socket.inet_ntop(socket.AF_INET, raw[::-1])
    except (ValueError, OSError):
        return hex_ip


def _decode_proc_ipv6(hex_ip: str) -> str:
    try:
        raw = bytes.fromhex(hex_ip)
        # Linux /proc/net/tcp6 encodes four 32-bit little-endian words
        fixed = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
        addr = ipaddress.IPv6Address(fixed)
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except (ValueError, OSError):
        return hex_ip


PROC_TCP_STATES = {
    "01": "ESTAB",
    "02": "SYN-SENT",
    "03": "SYN-RECV",
    "04": "FIN-WAIT-1",
    "05": "FIN-WAIT-2",
    "06": "TIME-WAIT",
    "07": "CLOSE",
    "08": "CLOSE-WAIT",
    "09": "LAST-ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}


def parse_proc_net_tcp(proc_dir: Path) -> list[dict[str, Any]]:
    """Parse /proc/net/tcp and /proc/net/tcp6 in pure Python (zero dependency on `ss`)."""
    conns: list[dict[str, Any]] = []
    for fname, is_v6 in [("net/tcp", False), ("net/tcp6", True)]:
        fpath = root_join(proc_dir, fname)
        if not fpath.is_file():
            continue
        lines = read_text(fpath).splitlines()
        for line in lines[1:]:
            cols = line.split()
            if len(cols) < 10:
                continue
            local_hex, rem_hex = cols[1], cols[2]
            state_code = cols[3].upper()
            state = PROC_TCP_STATES.get(state_code, state_code)
            if state not in ("ESTAB", "SYN-SENT"):
                continue
            try:
                l_ip_h, l_port_h = local_hex.split(":")
                r_ip_h, r_port_h = rem_hex.split(":")
                l_ip = _decode_proc_ipv6(l_ip_h) if is_v6 else _decode_proc_ipv4(l_ip_h)
                r_ip = _decode_proc_ipv6(r_ip_h) if is_v6 else _decode_proc_ipv4(r_ip_h)
                l_port = int(l_port_h, 16)
                r_port = int(r_port_h, 16)
                uid = int(cols[7])
                inode = cols[9]
            except (ValueError, IndexError):
                continue
            conns.append(
                {
                    "local_ip": l_ip,
                    "local_port": l_port,
                    "remote_ip": r_ip,
                    "remote_port": r_port,
                    "state": state,
                    "uid": uid,
                    "inode": inode,
                    "ipv6": is_v6,
                }
            )
    return conns


def load_passwd_uid_map(root: Path) -> dict[int, str]:
    uid_map: dict[int, str] = {}
    passwd = root_join(root, "/etc/passwd")
    if not passwd.is_file():
        return uid_map
    for line in read_text(passwd).splitlines():
        parts = line.split(":")
        if len(parts) >= 3:
            try:
                uid_map[int(parts[2])] = parts[0]
            except ValueError:
                continue
    return uid_map


# ── Process truth, masquerading, LD_PRELOAD, PTY & binary checks ──

def _read_link_or_text(path: Path) -> str:
    try:
        return os.readlink(path)
    except OSError:
        # Support offline forensic procfs snapshots where symlinks were saved as *.txt files
        if path.suffix == ".txt" and path.is_file():
            return read_text(path, 4096).strip()
        txt = path.with_name(path.name + ".txt")
        if txt.is_file():
            return read_text(txt, 4096).strip()
        return ""


def _parse_proc_status(path: Path) -> dict[str, Any]:
    info: dict[str, Any] = {}
    for line in read_text(path, 16384).splitlines():
        if ":" not in line:
            continue
        k, _, v = line.partition(":")
        k = k.strip()
        v = v.strip()
        if k == "PPid":
            try:
                info["ppid"] = int(v)
            except ValueError:
                pass
        elif k == "Uid":
            try:
                info["uid"] = int(v.split()[0])
            except (ValueError, IndexError):
                pass
        elif k == "Name":
            info["name"] = v
    return info


def scan_processes(
    proc_dir: Path | None,
    root: Path = Path("/"),
    tcp_conns: list[dict[str, Any]] | None = None,
    deep_procs: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Inspect procfs for masquerading, fileless/deleted exes, GS_* env, LD_PRELOAD,
    PTY+socket reverse shells, and live executable binary markers."""
    findings: list[dict[str, Any]] = []
    inode_to_proc: dict[str, dict[str, Any]] = {}
    if proc_dir is None or not proc_dir.is_dir():
        return findings, inode_to_proc

    uid_map = load_passwd_uid_map(root)
    inode_to_conn: dict[str, dict[str, Any]] = {}
    for c in tcp_conns or []:
        inode_to_conn[c["inode"]] = c

    proc_cache: dict[int, dict[str, Any]] = {}
    scanned_exe_paths: dict[str, dict[str, Any]] = {}

    for entry in proc_dir.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            raw_cmd = read_bytes(entry / "cmdline", 16384).split(b"\0")
            cmdline = [c.decode("utf-8", "replace") for c in raw_cmd if c]
            if not cmdline:
                continue  # kernel threads have empty cmdline

            exe = _read_link_or_text(entry / "exe")
            comm = read_text(entry / "comm", 256).strip()
            status = _parse_proc_status(entry / "status")
            uid = status.get("uid")
            ppid = status.get("ppid")
            username = uid_map.get(uid, str(uid)) if uid is not None else ""

            # Environment variable inspection (SAFETY: NEVER record GS_* values)
            raw_env = read_bytes(entry / "environ", 131072).split(b"\0")
            env_names: set[str] = set()
            ld_preload_vals: list[str] = []
            for item in raw_env:
                if not item:
                    continue
                k, sep, v = item.decode("utf-8", "replace").partition("=")
                if k in GS_ENV_NAMES:
                    env_names.add(k)
                elif k == "LD_PRELOAD" and sep and v.strip():
                    ld_preload_vals.append(v.strip())
            gs_env_sorted = sorted(env_names)

            # Inspect /proc/<pid>/fd for PTYs and socket inodes
            has_ptmx = False
            has_pts = False
            sock_inodes: list[str] = []
            fd_dir = entry / "fd"
            if fd_dir.is_dir():
                try:
                    for fd_entry in fd_dir.iterdir():
                        target = _read_link_or_text(fd_entry)
                        if not target:
                            continue
                        if target == "/dev/ptmx":
                            has_ptmx = True
                        elif target.startswith("/dev/pts/"):
                            has_pts = True
                        elif target.startswith("socket:[") and target.endswith("]"):
                            inode = target[8:-1]
                            sock_inodes.append(inode)
                except OSError:
                    pass

            # Inspect /proc/<pid>/maps for gsocket DSO or executable memfd/deleted maps
            maps_text = read_text(entry / "maps", 262144)
            maps_gsocket_dso = False
            maps_memfd_exec = False
            for mline in maps_text.splitlines():
                if "gsocket" in mline.lower() and ".so" in mline.lower():
                    maps_gsocket_dso = True
                if "r-xp" in mline and "/memfd:" in mline:
                    maps_memfd_exec = True

            clean_exe = exe.replace(" (deleted)", "").strip()
            exe_base = clean_exe.rsplit("/", 1)[-1] if clean_exe else ""
            argv0 = cmdline[0]
            argv0_tok = normalize_token(argv0)

            # Masquerading checks (both bracketed [kthread] and non-bracketed daemon spoofing)
            bracketed = bool(BRACKETED.fullmatch(argv0)) and exe != ""
            in_system_dir = clean_exe.startswith(SYSTEM_BIN_PREFIXES)
            in_suspicious_dir = clean_exe.startswith(SUSPICIOUS_PATH_PREFIXES)

            daemon_masq = False
            if exe and not bracketed:
                # Legitimate system symlink check (e.g. /usr/lib/systemd/systemd-udevd -> /usr/bin/udevadm)
                legit_sys_symlink = False
                if in_system_dir and argv0.startswith(SYSTEM_BIN_PREFIXES):
                    try:
                        argv_real = os.path.realpath(root_join(root, argv0))
                        exe_real = os.path.realpath(root_join(root, clean_exe))
                        if argv_real == exe_real:
                            legit_sys_symlink = True
                    except OSError:
                        pass

                # Case 1: argv0 or comm claims to be a well-known system daemon, but exe isn't that daemon
                if (
                    not legit_sys_symlink
                    and (
                        (argv0_tok in MASQ_TARGET_DAEMONS and exe_base != argv0_tok)
                        or (comm in MASQ_TARGET_DAEMONS and exe_base != comm and not exe_base.startswith(comm))
                    )
                    and not (in_system_dir and is_multicall_or_interpreter(exe_base))
                ):
                    daemon_masq = True
                # Case 2: executable lives in a writable/staging dir and spoofs its argv0/comm name
                elif in_suspicious_dir and exe_base and argv0_tok and argv0_tok != exe_base:
                    if not is_multicall_or_interpreter(exe_base):
                        daemon_masq = True

            memfd_exec = exe.startswith("/memfd:") or maps_memfd_exec
            deleted_exec = "(deleted)" in exe
            deleted_in_system = deleted_exec and in_system_dir

            # Correlate process sockets with outbound relay/443/7350 connections
            outbound_relay_conns: list[dict[str, Any]] = []
            for ino in sock_inodes:
                inode_to_proc[ino] = {
                    "pid": pid,
                    "argv0": argv0,
                    "comm": comm,
                    "exe": exe,
                    "uid": uid,
                    "user": username,
                    "suspicious_dir": in_suspicious_dir,
                    "masquerading": bracketed or daemon_masq,
                    "has_ptmx": has_ptmx,
                }
                c = inode_to_conn.get(ino)
                if c and c["remote_port"] in RELAY_EGRESS_PORTS:
                    outbound_relay_conns.append(c)

            # Behavioral reverse-shell check (arXiv:2511.18155 eBPF-PATROL / arXiv:2402.18329 LotL):
            # non-SSH/non-terminal binary holding /dev/ptmx AND outbound 443/7350 socket
            pty_outbound_shell = (
                has_ptmx
                and bool(outbound_relay_conns)
                and exe_base not in LEGIT_PTY_OR_SHELL_EXES
            )
            service_outbound_susp = (
                username in SERVICE_ACCOUNT_NAMES
                and bool(outbound_relay_conns)
                and (in_suspicious_dir or bracketed or daemon_masq or has_ptmx or has_pts)
            )

            ld_preload_susp = [
                v
                for v in ld_preload_vals
                if "gsocket" in v.lower()
                or any(tok.startswith(SUSPICIOUS_PATH_PREFIXES) for tok in re.split(r"[:\s]+", v) if tok)
            ]

            # Binary marker / packer scan directly on live process executable
            bin_analysis: dict[str, Any] = {}
            should_scan_exe = (
                deep_procs
                or bracketed
                or daemon_masq
                or memfd_exec
                or in_suspicious_dir
                or bool(gs_env_sorted)
                or pty_outbound_shell
                or bool(outbound_relay_conns)
                or exe_base in KNOWN_FILENAMES
            )
            if should_scan_exe:
                exe_path_obj = entry / "exe"
                cache_key = clean_exe or str(exe_path_obj)
                if cache_key in scanned_exe_paths:
                    bin_analysis = scanned_exe_paths[cache_key]
                else:
                    # On live Linux, reading /proc/<pid>/exe works even for deleted/memfd binaries!
                    data = read_bytes(exe_path_obj, 8 << 20)
                    if not data and clean_exe:
                        alt = root_join(root, clean_exe)
                        if alt.is_file():
                            data = read_bytes(alt, 8 << 20)
                    bin_analysis = analyze_binary_bytes(data) if data else {}
                    scanned_exe_paths[cache_key] = bin_analysis

            proc_cache[pid] = {
                "pid": pid,
                "ppid": ppid,
                "exe": exe,
                "exe_base": exe_base,
                "argv0": argv0,
                "comm": comm,
                "user": username,
                "has_pts": has_pts,
            }

            gs_bin_hits = bin_analysis.get("gsocket_strings") or []
            cap_cluster = bin_analysis.get("capability_cluster")
            packed_susp = bool(bin_analysis.get("packed_suspected")) and (
                in_suspicious_dir or bracketed or daemon_masq or bool(outbound_relay_conns)
            )

            triggered = any(
                [
                    bracketed,
                    daemon_masq,
                    memfd_exec,
                    deleted_exec,
                    bool(gs_env_sorted),
                    bool(ld_preload_susp),
                    maps_gsocket_dso,
                    pty_outbound_shell,
                    service_outbound_susp,
                    bool(gs_bin_hits),
                    bool(cap_cluster),
                    packed_susp,
                ]
            )
            if not triggered:
                continue

            # Update inode map with binary hit info so scan_network can cross-reference
            for ino in sock_inodes:
                if ino in inode_to_proc:
                    inode_to_proc[ino]["gsocket_strings"] = gs_bin_hits
                    inode_to_proc[ino]["memfd_or_deleted"] = memfd_exec or (deleted_exec and not deleted_in_system)

            rec: dict[str, Any] = {
                "pid": pid,
                "ppid": ppid,
                "user": username,
                "argv0": argv0,
                "comm": comm,
                "exe": exe,
                "kernel_style_argv0": bracketed,
                "daemon_masquerade": daemon_masq,
                "deleted_or_memfd": memfd_exec or (deleted_exec and not deleted_in_system),
                "memfd_exec": memfd_exec,
                "deleted_exec": deleted_exec,
                "deleted_package_binary": deleted_in_system
                and not (
                    bracketed
                    or daemon_masq
                    or gs_env_sorted
                    or gs_bin_hits
                    or pty_outbound_shell
                    or maps_gsocket_dso
                ),
                "gs_env_names": gs_env_sorted,
                "ld_preload_suspicious": ld_preload_susp,
                "maps_gsocket_dso": maps_gsocket_dso,
                "pty_outbound_shell": pty_outbound_shell,
                "service_outbound_suspicious": service_outbound_susp,
                "note": "exe link & fd/maps telemetry are ground truth; cmdline/comm can be spoofed via exec -a or prctl(PR_SET_NAME).",
            }
            if gs_bin_hits:
                rec["exe_gsocket_strings"] = gs_bin_hits
            if cap_cluster:
                rec["exe_capability_cluster"] = cap_cluster
            if packed_susp:
                rec["exe_packed_suspected"] = True
            if outbound_relay_conns:
                rec["outbound_relay_peers"] = [
                    f"{c['remote_ip']}:{c['remote_port']}" for c in outbound_relay_conns
                ]
            findings.append(rec)
        except (OSError, ValueError):
            continue

    # Second pass: check if any flagged outbound-relay process spawned an interactive shell child
    flagged_by_pid = {f["pid"]: f for f in findings}
    for pinfo in proc_cache.values():
        ppid = pinfo.get("ppid")
        if ppid in flagged_by_pid and pinfo["exe_base"] in ("sh", "bash", "dash", "zsh", "ash"):
            parent = flagged_by_pid[ppid]
            if parent.get("outbound_relay_peers") or parent.get("pty_outbound_shell"):
                parent.setdefault("spawned_shells", []).append(
                    {"pid": pinfo["pid"], "exe": pinfo["exe"], "has_pts": pinfo["has_pts"]}
                )

    return findings, inode_to_proc


# ── Relay connections, GSRN pool, IPv6 & orphan sockets ────

def resolve_relay_ips(domains: list[str] | None = None, max_workers: int = 16) -> tuple[set[str], dict[str, str]]:
    """Concurrently resolve GSRN domains across IPv4 and IPv6."""
    targets = domains if domains is not None else RELAY_DOMAINS
    relay_ips: set[str] = set()
    ip_to_domain: dict[str, str] = {}

    def _lookup(dom: str) -> list[tuple[str, str]]:
        hits: list[tuple[str, str]] = []
        try:
            for res in socket.getaddrinfo(dom, None, socket.AF_UNSPEC, socket.SOCK_STREAM):
                ip = res[4][0]
                hits.append((ip, dom))
        except OSError:
            pass
        return hits

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for res_list in ex.map(_lookup, targets):
            for ip, dom in res_list:
                relay_ips.add(ip)
                ip_to_domain.setdefault(ip, dom)
    return relay_ips, ip_to_domain


def _fallback_ss_connections() -> list[dict[str, Any]]:
    conns: list[dict[str, Any]] = []
    try:
        out = subprocess.run(["ss", "-H", "-tnp"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return conns
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0] not in ("ESTAB", "SYN-SENT"):
            continue
        peer_raw = cols[4]
        # Handle IPv6 [addr]:port and IPv4 addr:port cleanly
        if peer_raw.startswith("[") and "]:" in peer_raw:
            r_ip, r_port_s = peer_raw[1:].rsplit("]:", 1)
        elif ":" in peer_raw:
            r_ip, r_port_s = peer_raw.rsplit(":", 1)
        else:
            continue
        try:
            r_port = int(r_port_s)
        except ValueError:
            continue
        pid_m = re.search(r"pid=(\d+)", " ".join(cols[5:]))
        conns.append(
            {
                "remote_ip": r_ip,
                "remote_port": r_port,
                "state": cols[0],
                "inode": "",
                "pid": int(pid_m.group(1)) if pid_m else None,
            }
        )
    return conns


def scan_network(
    tcp_conns: list[dict[str, Any]] | None = None,
    inode_to_proc: dict[str, dict[str, Any]] | None = None,
    resolve_dns: bool = True,
    is_root_user: bool = False,
    relay_ips_override: set[str] | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    inode_to_proc = inode_to_proc or {}

    if relay_ips_override is not None:
        relay_ips = set(relay_ips_override)
        ip_to_domain = {ip: "gs.thc.org" for ip in relay_ips}
    elif resolve_dns:
        relay_ips, ip_to_domain = resolve_relay_ips()
    else:
        relay_ips, ip_to_domain = set(), {}

    conns = tcp_conns if tcp_conns is not None else _fallback_ss_connections()

    for c in conns:
        r_ip = c["remote_ip"]
        r_port = c["remote_port"]
        state = c["state"]
        ino = c.get("inode", "")
        owner = inode_to_proc.get(ino)
        pid = owner["pid"] if owner else c.get("pid")
        exe = owner["exe"] if owner else ""

        is_gsrn_ip = r_ip in relay_ips
        is_gsrn_port = r_port in GSRN_DEFAULT_PORTS
        is_tor_socks = r_port in TOR_SOCKS_PORTS and r_ip in ("127.0.0.1", "::1")

        owner_suspicious = bool(
            owner
            and (
                owner.get("masquerading")
                or owner.get("suspicious_dir")
                or owner.get("has_ptmx")
                or owner.get("gsocket_strings")
                or owner.get("memfd_or_deleted")
            )
        )

        reason = ""
        category = ""
        if is_gsrn_ip:
            category = "gsrn_relay"
            reason = f"connection to GSRN relay infrastructure ({ip_to_domain.get(r_ip, 'relay')})"
        elif is_gsrn_port:
            category = "gsrn_port_7350"
            reason = "outbound connection on GSocket default relay port 7350 (possible custom/private GSRN)"
        elif r_port == 443 and owner_suspicious:
            category = "suspicious_443_egress"
            reason = "outbound TLS/443 connection from masqueraded, PTY-holding, or staging-path process"
        elif is_tor_socks and owner_suspicious:
            category = "tor_socks_egress"
            reason = "suspicious process routing through local Tor SOCKS port (possible gs-netcat -T)"

        if not category:
            continue

        orphan = bool(is_root_user and ino and owner is None and category in ("gsrn_relay", "gsrn_port_7350"))
        rec: dict[str, Any] = {
            "peer": f"{r_ip}:{r_port}",
            "remote_ip": r_ip,
            "remote_port": r_port,
            "state": state,
            "category": category,
            "note": reason,
        }
        if pid is not None:
            rec["pid"] = pid
        if exe:
            rec["exe"] = exe
        if orphan:
            rec["orphan_socket"] = True
            rec["note"] += " [ORPHAN SOCKET: no visible owning PID as root — possible /proc hiding rootkit]"
        findings.append(rec)

    return findings


# ── Passive PCAP / TLS-in-TLS / Encrypted Flow Analyzer ────
# Grounded in arXiv:2405.07848 (TLS fingerprinting), arXiv:2609.27311 (multi-view C2),
# arXiv:2611.31016 / arXiv:2611.15019 (TLS-in-TLS double handshake),
# arXiv:2612.39344 (ARTS TLS 1.3 C2), arXiv:2605.07536 (GESR MAD calibration),
# and arXiv:2506.08922 / arXiv:2209.00943 (encrypted C2 / interactive shell metadata).

def _iter_pcap_packets(path: Path):
    """Yield (timestamp_sec, linktype, frame_bytes) from .pcap or .pcapng files (stdlib-only)."""
    data = read_bytes(path, 128 << 20)
    if len(data) < 24:
        return
    magic = data[:4]

    # Classic PCAP
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        _, _, _, _, _, _, linktype = struct.unpack_from(endian + "IHHiIII", data, 0)
        off = 24
        while off + 16 <= len(data):
            ts_sec, ts_sub, incl_len, _ = struct.unpack_from(endian + "IIII", data, off)
            off += 16
            if off + incl_len > len(data):
                break
            ts = ts_sec + (ts_sub / 1e9 if nano else ts_sub / 1e6)
            yield ts, linktype, data[off : off + incl_len]
            off += incl_len
        return

    # PCAPNG (Section Header Block 0x0A0D0D0A)
    if magic == b"\x0a\x0d\x0d\x0a":
        off = 0
        endian = "<"
        if_linktypes: list[int] = []
        while off + 12 <= len(data):
            btype = struct.unpack_from(endian + "I", data, off)[0]
            if btype == 0x0A0D0D0A and off + 12 <= len(data):
                bom = data[off + 8 : off + 12]
                endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            blen = struct.unpack_from(endian + "I", data, off + 4)[0]
            if blen < 12 or off + blen > len(data):
                break
            if btype == 0x00000001 and blen >= 20:  # Interface Description Block
                lt = struct.unpack_from(endian + "H", data, off + 8)[0]
                if_linktypes.append(lt)
            elif btype == 0x00000006 and blen >= 32:  # Enhanced Packet Block
                if_id, ts_hi, ts_lo, cap_len, _ = struct.unpack_from(endian + "IIIII", data, off + 8)
                ts = ((ts_hi << 32) | ts_lo) / 1e6
                lt = if_linktypes[if_id] if if_id < len(if_linktypes) else 1
                pkt = data[off + 28 : off + 28 + cap_len]
                yield ts, lt, pkt
            off += blen


def _parse_ip_transport(linktype: int, frame: bytes) -> dict[str, Any] | None:
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack_from("!H", frame, 12)[0]
        off = 14
        if ethertype == 0x8100 and len(frame) >= 18:  # 802.1Q VLAN
            ethertype = struct.unpack_from("!H", frame, 16)[0]
            off = 18
    elif linktype == 113:  # Linux SLL
        if len(frame) < 16:
            return None
        ethertype = struct.unpack_from("!H", frame, 14)[0]
        off = 16
    elif linktype == 101:  # Raw IP
        if not frame:
            return None
        ver = frame[0] >> 4
        ethertype = 0x0800 if ver == 4 else 0x86DD if ver == 6 else 0
        off = 0
    else:
        return None

    if ethertype == 0x0800:  # IPv4
        if off + 20 > len(frame):
            return None
        ihl = (frame[off] & 0x0F) * 4
        proto = frame[off + 9]
        src_ip = socket.inet_ntop(socket.AF_INET, frame[off + 12 : off + 16])
        dst_ip = socket.inet_ntop(socket.AF_INET, frame[off + 16 : off + 20])
        l4_off = off + ihl
    elif ethertype == 0x86DD:  # IPv6
        if off + 40 > len(frame):
            return None
        proto = frame[off + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, frame[off + 8 : off + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, frame[off + 24 : off + 40])
        l4_off = off + 40
    else:
        return None

    if proto == 6 and l4_off + 20 <= len(frame):  # TCP
        sport, dport, seq, _, off_flags = struct.unpack_from("!HHIIH", frame, l4_off)
        tcp_hdr_len = ((off_flags >> 12) & 0xF) * 4
        flags = off_flags & 0x3F
        payload = frame[l4_off + tcp_hdr_len :]
        return {
            "proto": "tcp",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "sport": sport,
            "dport": dport,
            "seq": seq,
            "flags": flags,
            "payload": payload,
        }
    if proto == 17 and l4_off + 8 <= len(frame):  # UDP
        sport, dport, _ = struct.unpack_from("!HHH", frame, l4_off)
        return {
            "proto": "udp",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "sport": sport,
            "dport": dport,
            "payload": frame[l4_off + 8 :],
        }
    return None


def _parse_dns_qname(payload: bytes) -> str:
    if len(payload) < 13:
        return ""
    off = 12
    labels: list[str] = []
    while off < len(payload):
        ln = payload[off]
        if ln == 0:
            break
        if ln & 0xC0 or off + 1 + ln > len(payload):
            break
        labels.append(payload[off + 1 : off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels).lower()


def _parse_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    """Parse a TLS ClientHello record to extract JA4-style metadata and RFC 5054 SRP fields."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    if payload[5] != 0x01:  # HandshakeType.client_hello
        return None
    try:
        client_ver = struct.unpack_from("!H", payload, 9)[0]
        off = 43  # past record(5) + hs(4) + ver(2) + random(32)
        if off >= len(payload):
            return None
        sid_len = payload[off]
        off += 1 + sid_len
        if off + 2 > len(payload):
            return None
        cs_len = struct.unpack_from("!H", payload, off)[0]
        off += 2
        if off + cs_len > len(payload):
            return None
        ciphers = [
            struct.unpack_from("!H", payload, off + i)[0]
            for i in range(0, cs_len, 2)
            if off + i + 2 <= len(payload)
        ]
        off += cs_len
        if off >= len(payload):
            return None
        comp_len = payload[off]
        off += 1 + comp_len

        exts: list[int] = []
        sni = ""
        alpn = ""
        supported_ver = client_ver
        if off + 2 <= len(payload):
            ext_total = struct.unpack_from("!H", payload, off)[0]
            off += 2
            ext_end = min(len(payload), off + ext_total)
            while off + 4 <= ext_end:
                etype, elen = struct.unpack_from("!HH", payload, off)
                off += 4
                edata = payload[off : off + elen]
                off += elen
                exts.append(etype)
                if etype == 0x0000 and len(edata) >= 5:  # SNI
                    name_len = struct.unpack_from("!H", edata, 3)[0]
                    sni = edata[5 : 5 + name_len].decode("ascii", "replace").lower()
                elif etype == 0x0010 and len(edata) >= 3:  # ALPN
                    alen = edata[2]
                    alpn = edata[3 : 3 + alen].decode("ascii", "replace")
                elif etype == 0x002B and len(edata) >= 3:  # supported_versions
                    vlist = [
                        struct.unpack_from("!H", edata, 1 + i)[0]
                        for i in range(0, edata[0], 2)
                        if 1 + i + 2 <= len(edata)
                    ]
                    clean_v = [v for v in vlist if v not in TLS_GREASE_VALUES]
                    if clean_v:
                        supported_ver = max(clean_v)

        clean_ciphers = sorted(c for c in ciphers if c not in TLS_GREASE_VALUES)
        clean_exts = sorted(e for e in exts if e not in TLS_GREASE_VALUES and e not in (0x0000, 0x0010))
        ver_str = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}.get(supported_ver, "00")
        alpn_tag = (alpn[0] + alpn[-1]) if len(alpn) >= 2 else "00"
        c_hash = hashlib.sha256(",".join(f"{c:04x}" for c in clean_ciphers).encode()).hexdigest()[:12]
        e_hash = hashlib.sha256(",".join(f"{e:04x}" for e in clean_exts).encode()).hexdigest()[:12]
        ja4 = f"t{ver_str}{'d' if sni else 'i'}{min(len(clean_ciphers), 99):02d}{min(len(clean_exts), 99):02d}{alpn_tag}_{c_hash}_{e_hash}"

        srp_suites = [TLS_SRP_CIPHERS[c] for c in ciphers if c in TLS_SRP_CIPHERS]
        return {
            "ja4": ja4,
            "sni": sni,
            "alpn": alpn,
            "tls_version": ver_str,
            "cipher_count": len(clean_ciphers),
            "srp_ciphers": srp_suites,
            "has_srp_ext": TLS_EXT_SRP in exts,
        }
    except (struct.error, IndexError):
        return None


def _is_gsrn_domain(name: str) -> bool:
    n = name.strip(".").lower()
    if n in RELAY_BASE_DOMAINS:
        return True
    return any(n.endswith(suf) for suf in RELAY_DOMAIN_SUFFIXES)


def scan_pcap(pcap_path: Path) -> list[dict[str, Any]]:
    """Analyze a PCAP/PCAPNG for GSocket DNS, TLS-SRP ClientHello, TLS-in-TLS double
    handshakes, MAD-calibrated periodic beaconing, and interactive encrypted shells."""
    findings: list[dict[str, Any]] = []
    if not pcap_path.is_file():
        return findings

    dns_hits: set[str] = set()
    flows: dict[tuple[str, int, str, int], dict[str, Any]] = {}

    for ts, lt, frame in _iter_pcap_packets(pcap_path):
        pkt = _parse_ip_transport(lt, frame)
        if not pkt:
            continue
        if pkt["proto"] == "udp" and (pkt["dport"] == 53 or pkt["sport"] == 53):
            qname = _parse_dns_qname(pkt["payload"])
            if qname and _is_gsrn_domain(qname) and qname not in dns_hits:
                dns_hits.add(qname)
                findings.append(
                    {
                        "detector": "pcap_dns_gsrn",
                        "domain": qname,
                        "peer": f"{pkt['src_ip']} -> {pkt['dst_ip']}:53",
                        "severity": "high",
                        "note": "DNS query for GSRN relay domain",
                    }
                )
            continue

        if pkt["proto"] != "tcp" or not pkt["payload"]:
            continue

        # Canonical flow key oriented by client -> server (smaller well-known port as server)
        a = (pkt["src_ip"], pkt["sport"])
        b = (pkt["dst_ip"], pkt["dport"])
        if pkt["dport"] in RELAY_EGRESS_PORTS or (pkt["sport"] not in RELAY_EGRESS_PORTS and pkt["dport"] < pkt["sport"]):
            key = (a[0], a[1], b[0], b[1])
            direction = 1  # client -> server
        else:
            key = (b[0], b[1], a[0], a[1])
            direction = -1  # server -> client

        flow = flows.setdefault(
            key,
            {
                "client": f"{key[0]}:{key[1]}",
                "server": f"{key[2]}:{key[3]}",
                "server_port": key[3],
                "client_hello": None,
                "outer_tls_done": False,
                "app_records": [],  # list of (ts, direction, length)
                "all_pkts": [],  # list of (ts, direction, length)
            },
        )
        pl = pkt["payload"]
        flow["all_pkts"].append((ts, direction, len(pl)))

        # Inspect TLS records inside TCP payload
        if len(pl) >= 5 and pl[1] == 0x03 and pl[2] in (0x00, 0x01, 0x02, 0x03, 0x04):
            rtype = pl[0]
            if rtype == 0x16 and direction == 1 and flow["client_hello"] is None:
                ch = _parse_tls_client_hello(pl)
                if ch:
                    flow["client_hello"] = ch
            elif rtype == 0x14:  # ChangeCipherSpec
                flow["outer_tls_done"] = True
            elif rtype == 0x17:  # Application Data
                flow["outer_tls_done"] = True
                flow["app_records"].append((ts, direction, len(pl)))
        elif flow["outer_tls_done"]:
            flow["app_records"].append((ts, direction, len(pl)))

    # Evaluate collected TCP flows
    for key, flow in flows.items():
        server = flow["server"]
        sport = flow["server_port"]
        ch = flow["client_hello"]

        # 1. TLS-SRP & JA4 ClientHello checks (arXiv:2405.07848, arXiv:2609.27311)
        if ch:
            if ch["srp_ciphers"] or ch["has_srp_ext"]:
                findings.append(
                    {
                        "detector": "pcap_tls_srp",
                        "peer": server,
                        "client": flow["client"],
                        "ja4": ch["ja4"],
                        "srp_ciphers": ch["srp_ciphers"],
                        "has_srp_ext": ch["has_srp_ext"],
                        "severity": "high",
                        "note": "RFC 5054 TLS-SRP handshake detected — signature of GSocket end-to-end encrypted channel",
                    }
                )
            elif ch["sni"] and _is_gsrn_domain(ch["sni"]):
                findings.append(
                    {
                        "detector": "pcap_tls_gsrn_sni",
                        "peer": server,
                        "client": flow["client"],
                        "sni": ch["sni"],
                        "ja4": ch["ja4"],
                        "severity": "high",
                        "note": "TLS ClientHello SNI targets GSRN relay domain",
                    }
                )
            elif sport == 7350 or (sport == 443 and not ch["sni"] and not ch["alpn"]):
                findings.append(
                    {
                        "detector": "pcap_tls_anomalous_ch",
                        "peer": server,
                        "client": flow["client"],
                        "ja4": ch["ja4"],
                        "severity": "medium" if sport == 7350 else "low",
                        "note": "SNI-less/ALPN-less TLS ClientHello on relay port (possible custom GSRN or tunnel)",
                    }
                )

        # 2. TLS-in-TLS ("Double Handshake") sequence check (arXiv:2611.31016, Xue et al.)
        app = flow["app_records"]
        if len(app) >= 4 and (ch is not None or sport in RELAY_EGRESS_PORTS):
            # Collapse consecutive same-direction records into Request-Response Pairs (RRPs)
            rrps: list[tuple[int, int]] = []
            for _, d, ln in app[:16]:
                if rrps and rrps[-1][0] == d:
                    rrps[-1] = (d, rrps[-1][1] + ln)
                else:
                    rrps.append((d, ln))
            # Pattern: alternating turns (>=4 turns) where early turns carry handshake-sized payloads
            # (inner ClientHello/ServerHello/SRP key exchange: 160-2400 bytes) in both directions
            if len(rrps) >= 4:
                c_bursts = [ln for d, ln in rrps[:6] if d == 1 and 160 <= ln <= 2400]
                s_bursts = [ln for d, ln in rrps[:6] if d == -1 and 160 <= ln <= 4096]
                if len(c_bursts) >= 2 and len(s_bursts) >= 2:
                    findings.append(
                        {
                            "detector": "pcap_tls_in_tls",
                            "peer": server,
                            "client": flow["client"],
                            "rrp_sizes": [d * ln for d, ln in rrps[:8]],
                            "severity": "medium",
                            "note": "Encapsulated double-handshake RRP burst inside TLS AppData (TLS-in-TLS / nested GSRN+SRP signature; arXiv:2611.31016)",
                        }
                    )

        # 3. Post-handshake encrypted C2 flow metadata (arXiv:2612.39344, arXiv:2605.07536, arXiv:2209.00943)
        pkts = app if len(app) >= 8 else flow["all_pkts"]
        if len(pkts) >= 8 and sport in RELAY_EGRESS_PORTS:
            # 3a. MAD-calibrated beaconing / periodic keep-alive detection (GESR arXiv:2605.07536)
            c2s_ts = [t for t, d, _ in pkts if d == 1]
            c2s_sizes = [ln for _, d, ln in pkts if d == 1]
            if len(c2s_ts) >= 6:
                iats = [c2s_ts[i] - c2s_ts[i - 1] for i in range(1, len(c2s_ts)) if c2s_ts[i] > c2s_ts[i - 1]]
                if len(iats) >= 5:
                    med_iat = statistics.median(iats)
                    mad_iat = statistics.median([abs(x - med_iat) for x in iats])
                    med_sz = statistics.median(c2s_sizes)
                    if med_iat >= 3.0 and med_sz <= 256 and (mad_iat / med_iat) <= 0.15:
                        findings.append(
                            {
                                "detector": "pcap_periodic_keepalive",
                                "peer": server,
                                "client": flow["client"],
                                "median_iat_sec": round(med_iat, 3),
                                "mad_ratio": round(mad_iat / med_iat, 4),
                                "intervals": len(iats),
                                "severity": "medium",
                                "note": "Low-jitter periodic keep-alive/beacon in encrypted flow (MAD-calibrated; arXiv:2605.07536 / 2612.39344)",
                            }
                        )

            # 3b. Interactive encrypted reverse-shell keystroke/echo dynamics (arXiv:2209.00943)
            small_ratio = sum(1 for _, _, ln in pkts if ln <= 180) / len(pkts)
            echo_pairs = 0
            for i in range(1, len(pkts)):
                t0, d0, l0 = pkts[i - 1]
                t1, d1, l1 = pkts[i]
                if d0 != d1 and (t1 - t0) <= 0.35 and l0 <= 160 and l1 <= 256:
                    echo_pairs += 1
            if small_ratio >= 0.65 and echo_pairs >= 5:
                findings.append(
                    {
                        "detector": "pcap_interactive_shell",
                        "peer": server,
                        "client": flow["client"],
                        "small_packet_ratio": round(small_ratio, 3),
                        "echo_pairs": echo_pairs,
                        "severity": "medium",
                        "note": "Encrypted interactive shell / keystroke-echo timing pattern on relay port (arXiv:2209.00943)",
                    }
                )

    return findings


# ── Auditd Provenance & LotL Reverse-Shell Analyzer ────────
# Grounded in arXiv:2402.18329 (LotL reverse-shell detection on auditd)
# and arXiv:2510.08479 / arXiv:2612.23934 (provenance capture & runtime correlation).

AUDIT_ID_RE = re.compile(r"msg=audit\(([^)]+)\)")
AUDIT_KV_RE = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")
MEMFD_SYSCALL_NRS = {"319", "279"}  # x86_64=319, arm64=279
PRCTL_SYSCALL_NRS = {"157", "167"}  # x86_64=157, arm64=167


def _decode_audit_hex(val: str) -> str:
    val = val.strip('"')
    if len(val) >= 2 and len(val) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", val):
        try:
            return bytes.fromhex(val).replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except ValueError:
            pass
    return val


def _decode_audit_saddr(hex_saddr: str) -> tuple[str, int] | None:
    try:
        raw = bytes.fromhex(hex_saddr)
        if len(raw) < 8:
            return None
        family = struct.unpack_from("<H", raw, 0)[0]
        if family == 2 and len(raw) >= 8:  # AF_INET
            port = struct.unpack_from("!H", raw, 2)[0]
            ip = socket.inet_ntop(socket.AF_INET, raw[4:8])
            return ip, port
        if family == 10 and len(raw) >= 24:  # AF_INET6
            port = struct.unpack_from("!H", raw, 2)[0]
            ip = socket.inet_ntop(socket.AF_INET6, raw[8:24])
            return ip, port
    except (ValueError, OSError, struct.error):
        pass
    return None


def scan_audit_logs(audit_paths: list[Path], relay_ips: set[str] | None = None) -> list[dict[str, Any]]:
    """Reconstruct per-event and per-PID provenance signals from Linux auditd logs."""
    findings: list[dict[str, Any]] = []
    relay_ips = relay_ips or set()
    events: dict[str, dict[str, Any]] = defaultdict(dict)

    for path in audit_paths:
        if not path.is_file():
            continue
        for line in read_text(path, 16 << 20).splitlines():
            m = AUDIT_ID_RE.search(line)
            if not m:
                continue
            eid = m.group(1)
            kv = {k: v.strip('"') for k, v in AUDIT_KV_RE.findall(line)}
            rec_type = kv.get("type", "")
            ev = events[eid]
            if rec_type == "SYSCALL":
                ev["syscall"] = kv.get("syscall", "")
                ev["pid"] = kv.get("pid", "")
                ev["ppid"] = kv.get("ppid", "")
                ev["exe"] = kv.get("exe", "")
                ev["comm"] = kv.get("comm", "")
                ev["a0"] = kv.get("a0", "")
                ev["source"] = str(path)
            elif rec_type == "EXECVE":
                ev["execve_a0"] = _decode_audit_hex(kv.get("a0", ""))
                args = [_decode_audit_hex(v) for k, v in kv.items() if re.fullmatch(r"a\d+", k)]
                ev["execve_cmd"] = " ".join(args)
            elif rec_type == "PROCTITLE":
                ev["proctitle"] = _decode_audit_hex(kv.get("proctitle", ""))
            elif rec_type == "SOCKADDR":
                ev["saddr"] = kv.get("saddr", "")

    pid_memfd: set[str] = set()
    pid_prctl: set[str] = set()

    for eid, ev in events.items():
        sc = ev.get("syscall", "")
        pid = ev.get("pid", "")
        exe = ev.get("exe", "")
        comm = ev.get("comm", "")
        cmd = ev.get("execve_cmd") or ev.get("proctitle") or ""
        a0_cmd = ev.get("execve_a0") or (cmd.split()[0] if cmd else "")

        if sc in MEMFD_SYSCALL_NRS:
            pid_memfd.add(pid)
            findings.append(
                {
                    "detector": "audit_memfd_create",
                    "event_id": eid,
                    "pid": pid,
                    "exe": exe,
                    "severity": "high",
                    "note": "auditd recorded memfd_create syscall (fileless ELF staging)",
                }
            )
        if sc in PRCTL_SYSCALL_NRS and ev.get("a0", "").lower() in ("f", "0xf", "15"):
            pid_prctl.add(pid)
            if exe.startswith(SUSPICIOUS_PATH_PREFIXES) or exe.rsplit("/", 1)[-1] in KNOWN_FILENAMES:
                findings.append(
                    {
                        "detector": "audit_prctl_rename",
                        "event_id": eid,
                        "pid": pid,
                        "exe": exe,
                        "comm": comm,
                        "severity": "high",
                        "note": "prctl(PR_SET_NAME) invoked from writable/known-implant executable path",
                    }
                )

        # Historical exec -a masquerading in EXECVE / PROCTITLE
        if exe and a0_cmd:
            exe_base = exe.rsplit("/", 1)[-1]
            a0_tok = normalize_token(a0_cmd)
            if BRACKETED.fullmatch(a0_cmd) or (
                a0_tok in MASQ_TARGET_DAEMONS
                and exe_base != a0_tok
                and not (exe.startswith(SYSTEM_BIN_PREFIXES) and is_multicall_or_interpreter(exe_base))
            ):
                findings.append(
                    {
                        "detector": "audit_exec_masquerade",
                        "event_id": eid,
                        "pid": pid,
                        "exe": exe,
                        "argv0": a0_cmd,
                        "severity": "high",
                        "note": "auditd EXECVE/PROCTITLE argv0 diverges from exe (historical exec -a masquerade)",
                    }
                )

        # LotL deploy / GSocket command line
        if cmd:
            high, _, pats = _match_persistence_text(cmd)
            if high or pats:
                findings.append(
                    {
                        "detector": "audit_lotl_gsocket_cmd",
                        "event_id": eid,
                        "pid": pid,
                        "exe": exe,
                        "markers": high + pats,
                        "severity": "high",
                        "note": "auditd recorded GSocket/LotL deployment or execution command (arXiv:2402.18329)",
                    }
                )

        # Outbound SOCKADDR to GSRN IP or port 7350 (or 443 after memfd/prctl)
        if ev.get("saddr"):
            parsed = _decode_audit_saddr(ev["saddr"])
            if parsed:
                ip, port = parsed
                if ip in relay_ips or port in GSRN_DEFAULT_PORTS or (
                    port == 443 and (pid in pid_memfd or pid in pid_prctl or exe.startswith(SUSPICIOUS_PATH_PREFIXES))
                ):
                    findings.append(
                        {
                            "detector": "audit_outbound_relay",
                            "event_id": eid,
                            "pid": pid,
                            "exe": exe,
                            "peer": f"{ip}:{port}",
                            "severity": "high",
                            "note": "auditd SOCKADDR outbound connection to GSRN/7350 or from suspicious/renamed process",
                        }
                    )

    return findings


# ── eBPF Runtime Telemetry Generator & Ingestor ────────────
# Grounded in arXiv:2612.23934, arXiv:2511.18155 (eBPF-PATROL),
# arXiv:2508.02736 (AgentSight TLS uprobes), and arXiv:2503.02402 (Trace of the Times).

BPFTRACE_TEMPLATE = r'''#!/usr/bin/env bpftrace
/*
 * gsocket-hunter eBPF runtime telemetry probes (arXiv:2612.23934, 2511.18155, 2508.02736, 2503.02402)
 * Usage:
 *   sudo bpftrace gsocket-probes.bt > ebpf-events.jsonl
 *   python3 gsocket-hunter.py --ebpf-log ebpf-events.jsonl
 */

tracepoint:syscalls:sys_enter_memfd_create
{
  printf("{\"event\":\"memfd_create\",\"pid\":%d,\"ppid\":%d,\"uid\":%d,\"comm\":\"%s\"}\n",
         pid, curtask->real_parent->tgid, uid, comm);
}

tracepoint:syscalls:sys_enter_prctl
/args->option == 15/
{
  printf("{\"event\":\"prctl_set_name\",\"pid\":%d,\"ppid\":%d,\"uid\":%d,\"comm\":\"%s\",\"new_name\":\"%s\"}\n",
         pid, curtask->real_parent->tgid, uid, comm, str(args->arg2));
}

tracepoint:syscalls:sys_enter_execve
{
  printf("{\"event\":\"execve\",\"pid\":%d,\"ppid\":%d,\"uid\":%d,\"comm\":\"%s\",\"filename\":\"%s\",\"argv0\":\"%s\"}\n",
         pid, curtask->real_parent->tgid, uid, comm, str(args->filename), str(args->argv[0]));
}

tracepoint:syscalls:sys_enter_openat
/str(args->filename) == "/dev/ptmx"/
{
  printf("{\"event\":\"ptmx_open\",\"pid\":%d,\"ppid\":%d,\"uid\":%d,\"comm\":\"%s\"}\n",
         pid, curtask->real_parent->tgid, uid, comm);
}

tracepoint:syscalls:sys_enter_connect
/args->uservaddr->sa_family == 2/
{
  $sa = (struct sockaddr_in *)args->uservaddr;
  $port = ($sa->sin_port >> 8) | (($sa->sin_port & 0xff) << 8);
  if ($port == 7350 || $port == 443) {
    printf("{\"event\":\"connect\",\"pid\":%d,\"uid\":%d,\"comm\":\"%s\",\"dst_ip\":\"%s\",\"dst_port\":%d}\n",
           pid, uid, comm, ntop(AF_INET, $sa->sin_addr.s_addr), $port);
  }
}

/* Optional OpenSSL SRP uprobe (AgentSight arXiv:2508.02736) - adjust libssl path for your distro:
uprobe:/usr/lib/x86_64-linux-gnu/libssl.so.3:SSL_CTX_set_srp_username
{
  printf("{\"event\":\"ssl_srp_uprobe\",\"pid\":%d,\"uid\":%d,\"comm\":\"%s\"}\n", pid, uid, comm);
}
*/

/* Rootkit getdents64 latency baseline (Trace of the Times arXiv:2503.02402) */
tracepoint:syscalls:sys_enter_getdents64 { @gd_ts[tid] = nsecs; }
tracepoint:syscalls:sys_exit_getdents64
/@gd_ts[tid]/
{
  $dur_us = (nsecs - @gd_ts[tid]) / 1000;
  delete(@gd_ts[tid]);
  if ($dur_us > 50000) {
    printf("{\"event\":\"getdents64_latency_anomaly\",\"pid\":%d,\"comm\":\"%s\",\"duration_us\":%d}\n",
           pid, comm, $dur_us);
  }
}
'''


def scan_ebpf_events(ebpf_path: Path, relay_ips: set[str] | None = None) -> list[dict[str, Any]]:
    """Correlate JSONL eBPF runtime probe events per PID into behavioral detections."""
    findings: list[dict[str, Any]] = []
    if not ebpf_path.is_file():
        return findings
    relay_ips = relay_ips or set()

    by_pid: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for line in read_text(ebpf_path, 16 << 20).splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        pid = ev.get("pid")
        if isinstance(pid, int):
            by_pid[pid].append(ev)

    for pid, evs in by_pid.items():
        types = {e.get("event") for e in evs}
        comms = sorted({str(e.get("comm", "")) for e in evs if e.get("comm")})

        # Multi-stage fileless execution: memfd_create + execve (arXiv:2612.23934)
        if "memfd_create" in types and "execve" in types:
            findings.append(
                {
                    "detector": "ebpf_memfd_exec_chain",
                    "pid": pid,
                    "comms": comms,
                    "severity": "high",
                    "note": "eBPF traced memfd_create followed by execve (fileless ELF execution; arXiv:2612.23934)",
                }
            )

        # OpenSSL SRP uprobe (AgentSight arXiv:2508.02736)
        if "ssl_srp_uprobe" in types:
            findings.append(
                {
                    "detector": "ebpf_ssl_srp_uprobe",
                    "pid": pid,
                    "comms": comms,
                    "severity": "high",
                    "note": "eBPF OpenSSL uprobe caught TLS-SRP API call (AgentSight correlation; arXiv:2508.02736)",
                }
            )

        # prctl(PR_SET_NAME) masquerade + outbound 443/7350 or PTY
        prctl_evs = [e for e in evs if e.get("event") == "prctl_set_name"]
        conn_evs = [e for e in evs if e.get("event") == "connect"]
        if prctl_evs and (
            any(
                BRACKETED.fullmatch(str(e.get("new_name", "")))
                or normalize_token(str(e.get("new_name", ""))) in MASQ_TARGET_DAEMONS
                for e in prctl_evs
            )
            or conn_evs
        ):
            findings.append(
                {
                    "detector": "ebpf_prctl_masquerade",
                    "pid": pid,
                    "comms": comms,
                    "new_names": [e.get("new_name") for e in prctl_evs],
                    "severity": "high",
                    "note": "eBPF traced runtime prctl(PR_SET_NAME) masquerading",
                }
            )

        # PTY allocation + outbound 443/7350 reverse shell (eBPF-PATROL arXiv:2511.18155)
        if "ptmx_open" in types and conn_evs:
            if not any(c in LEGIT_PTY_OR_SHELL_EXES for c in comms):
                findings.append(
                    {
                        "detector": "ebpf_pty_reverse_shell",
                        "pid": pid,
                        "comms": comms,
                        "peers": [f"{e.get('dst_ip')}:{e.get('dst_port')}" for e in conn_evs],
                        "severity": "high",
                        "note": "eBPF correlated /dev/ptmx allocation with outbound 443/7350 connect (eBPF-PATROL; arXiv:2511.18155)",
                    }
                )

        # Outbound connect to port 7350 or GSRN relay IP
        for ce in conn_evs:
            dip = str(ce.get("dst_ip", ""))
            dport = ce.get("dst_port")
            if dip in relay_ips or dport in GSRN_DEFAULT_PORTS:
                findings.append(
                    {
                        "detector": "ebpf_gsrn_connect",
                        "pid": pid,
                        "comms": comms,
                        "peer": f"{dip}:{dport}",
                        "severity": "high",
                        "note": "eBPF traced outbound connect to GSRN IP or default port 7350",
                    }
                )

        # getdents64 temporal anomaly (Trace of the Times arXiv:2503.02402)
        lat_evs = [e for e in evs if e.get("event") == "getdents64_latency_anomaly"]
        if len(lat_evs) >= 3:
            findings.append(
                {
                    "detector": "ebpf_getdents_latency",
                    "pid": pid,
                    "comms": comms,
                    "count": len(lat_evs),
                    "severity": "medium",
                    "note": "Repeated getdents64 kernel timing anomalies (possible rootkit hiding; arXiv:2503.02402)",
                }
            )

    return findings


# ── Scoring / verdict engine ───────────────────────────────

def score_host_detailed(
    findings: dict[str, Any],
) -> tuple[int, str, list[str], dict[str, int], list[dict[str, Any]]]:
    breakdown: dict[str, int] = {
        "files": 0,
        "persistence": 0,
        "processes": 0,
        "network": 0,
        "pcap": 0,
        "audit": 0,
        "ebpf": 0,
    }
    reasons: list[str] = []
    signals: list[dict[str, Any]] = []

    def add_pts(plane: str, pts: int, reason: str) -> None:
        breakdown[plane] += pts
        reasons.append(reason)
        signals.append({"plane": plane, "points": pts, "reason": reason})

    files = findings.get("files", [])
    persistence = findings.get("persistence", [])
    processes = findings.get("processes", [])
    network = findings.get("network", [])
    pcap = findings.get("pcap", [])
    audit = findings.get("audit", [])
    ebpf = findings.get("ebpf", [])

    # 1. File & ELF binary signals
    for f in files:
        if f.get("gsocket_strings"):
            add_pts("files", 45, f"gsocket strings in binary: {f['path']} ({', '.join(f['gsocket_strings'])})")
        elif f.get("capability_cluster"):
            add_pts("files", 30, f"stripped ELF with GSocket SRP+PTY/prctl capability cluster: {f['path']}")
        elif f.get("packed_suspected"):
            add_pts("files", 20, f"packed/high-entropy ELF in staging path: {f['path']} (entropy={f.get('elf_entropy')})")

        if f.get("is_elf") and Path(f["path"]).name in KNOWN_FILENAMES:
            add_pts("files", 10, f"known deployment filename: {f['path']}")
        if ".gs-" in f["path"]:
            add_pts("files", 10, f"hidden staging path: {f['path']}")
        if "fake SSH key" in f.get("note", ""):
            add_pts("files", 20, f"disguised non-PEM SSH key file: {f['path']}")

    # 2. Persistence signals & genuine correlation with discovered artifacts
    artifact_paths = {f["path"] for f in files}
    artifact_names = {Path(f["path"]).name for f in files}
    has_secret_file = any(
        f["path"].endswith(".dat") or f["path"].endswith(".gs") or "fake SSH key" in f.get("note", "")
        for f in files
    )
    high_persist = [p for p in persistence if p.get("confidence") == "high"]
    for p in persistence:
        if p["surface"] == "ld_preload":
            pts = 35 if p.get("confidence") == "high" else 15
            add_pts("persistence", pts, f"LD_PRELOAD persistence in {p['path']}: {', '.join(p.get('markers', []))}")
        elif p.get("confidence") == "high":
            add_pts(
                "persistence",
                25,
                f"high-confidence persistence in {p['path']} ({', '.join(p.get('markers', [])[:4])})",
            )
        else:
            add_pts(
                "persistence",
                10,
                f"contextual persistence markers in {p['path']} ({', '.join(p.get('markers', [])[:4])})",
            )

    linked_persist = any(
        any(ref in artifact_paths or Path(ref).name in artifact_names for ref in p.get("referenced_paths", []))
        for p in persistence
    )
    if (high_persist or linked_persist) and has_secret_file:
        add_pts("persistence", 20, "persistence surface correlates with disguised binary or secret key file")

    # 3. Live process signals (with false-positive cap on benign deleted package binaries)
    deleted_pkg_pts = 0
    for p in processes:
        if p.get("kernel_style_argv0"):
            add_pts("processes", 35, f"pid {p['pid']}: bracketed argv0 '{p['argv0']}' with userspace exe {p['exe']}")
        if p.get("daemon_masquerade"):
            add_pts(
                "processes",
                35,
                f"pid {p['pid']}: daemon masquerade (argv0='{p['argv0']}', comm='{p.get('comm', '')}', exe='{p['exe']}')",
            )
        if p.get("memfd_exec"):
            add_pts("processes", 30, f"pid {p['pid']}: fileless memfd executable ({p['exe']})")
        elif p.get("deleted_exec"):
            if p.get("deleted_package_binary"):
                if deleted_pkg_pts < 10:
                    add = min(5, 10 - deleted_pkg_pts)
                    deleted_pkg_pts += add
                    add_pts("processes", add, f"pid {p['pid']}: un-restarted deleted system binary ({p['exe']}) [low-weight]")
            else:
                add_pts("processes", 25, f"pid {p['pid']}: deleted executable outside system paths ({p['exe']})")
        if p.get("gs_env_names"):
            add_pts("processes", 30, f"pid {p['pid']}: GSocket env var names present {p['gs_env_names']}")
        if p.get("ld_preload_suspicious") or p.get("maps_gsocket_dso"):
            add_pts("processes", 30, f"pid {p['pid']}: suspicious LD_PRELOAD / gsocket DSO mapping")
        if p.get("pty_outbound_shell"):
            add_pts(
                "processes",
                35,
                f"pid {p['pid']}: non-terminal binary holds /dev/ptmx + outbound relay socket ({', '.join(p.get('outbound_relay_peers', []))})",
            )
        if p.get("spawned_shells"):
            add_pts("processes", 20, f"pid {p['pid']}: outbound-relay process spawned interactive shell child")
        if p.get("exe_gsocket_strings"):
            add_pts(
                "processes",
                45,
                f"pid {p['pid']}: running executable contains GSocket strings ({', '.join(p['exe_gsocket_strings'])})",
            )
        elif p.get("exe_capability_cluster"):
            add_pts("processes", 30, f"pid {p['pid']}: stripped running binary has SRP+PTY/prctl capability cluster")
        elif p.get("exe_packed_suspected"):
            add_pts("processes", 20, f"pid {p['pid']}: packed/high-entropy running executable ({p['exe']})")

    # 4. Network signals
    for n in network:
        cat = n.get("category", "gsrn_relay")
        if cat == "gsrn_relay":
            add_pts("network", 35, f"established connection to GSRN relay {n['peer']}")
        elif cat == "gsrn_port_7350":
            add_pts("network", 30, f"outbound connection on GSocket default port 7350 ({n['peer']})")
        elif cat == "suspicious_443_egress":
            add_pts("network", 25, f"outbound 443 connection from suspicious process ({n['peer']}, pid={n.get('pid')})")
        elif cat == "tor_socks_egress":
            add_pts("network", 25, f"suspicious process routing over Tor SOCKS ({n['peer']}, pid={n.get('pid')})")
        if n.get("orphan_socket"):
            add_pts("network", 35, f"orphan GSRN/7350 socket with no visible owning PID ({n['peer']})")

    # 5. Passive PCAP / TLS-in-TLS / encrypted flow signals
    pcap_weights = {
        "pcap_dns_gsrn": 35,
        "pcap_tls_srp": 50,
        "pcap_tls_gsrn_sni": 40,
        "pcap_tls_in_tls": 30,
        "pcap_periodic_keepalive": 20,
        "pcap_interactive_shell": 25,
        "pcap_tls_anomalous_ch": 15,
    }
    for pf in pcap:
        w = pcap_weights.get(pf.get("detector", ""), 15)
        add_pts("pcap", w, f"pcap [{pf['detector']}]: {pf.get('domain') or pf.get('peer')} — {pf['note']}")

    # 6. Auditd provenance signals
    audit_weights = {
        "audit_memfd_create": 30,
        "audit_prctl_rename": 30,
        "audit_exec_masquerade": 35,
        "audit_lotl_gsocket_cmd": 40,
        "audit_outbound_relay": 30,
    }
    for af in audit:
        w = audit_weights.get(af.get("detector", ""), 15)
        add_pts("audit", w, f"auditd [{af['detector']}]: pid={af.get('pid')} exe={af.get('exe')} — {af['note']}")

    # 7. eBPF runtime telemetry signals
    ebpf_weights = {
        "ebpf_memfd_exec_chain": 40,
        "ebpf_ssl_srp_uprobe": 50,
        "ebpf_prctl_masquerade": 35,
        "ebpf_pty_reverse_shell": 40,
        "ebpf_gsrn_connect": 35,
        "ebpf_getdents_latency": 20,
    }
    for ef in ebpf:
        w = ebpf_weights.get(ef.get("detector", ""), 15)
        add_pts("ebpf", w, f"ebpf [{ef['detector']}]: pid={ef.get('pid')} — {ef['note']}")

    score = sum(breakdown.values())
    if score >= 80:
        verdict = "PROBABLE UNAUTHORIZED GSOCKET BACKDOOR"
    elif score >= 50:
        verdict = "INVESTIGATE - multiple correlated signals"
    elif score >= 15:
        verdict = "WEAK SIGNALS - review manually"
    else:
        verdict = "NO SIGNIFICANT FINDINGS"
    return score, verdict, reasons, breakdown, signals


def score_host(findings: dict[str, Any]) -> tuple[int, str, list[str]]:
    score, verdict, reasons, _, _ = score_host_detailed(findings)
    return score, verdict, reasons


# ── Remote HTTP key-file probe ─────────────────────────────

def probe_url(base: str, path: str, timeout: float = 8.0) -> dict[str, Any] | None:
    parsed = urllib.parse.urlparse(base)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    url = base.rstrip("/") + "/" + path.lstrip("/")
    req = urllib.request.Request(url, headers={"User-Agent": f"gsocket-hunter/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            body = resp.read(65536)
            status = resp.status
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None
    if status != 200 or not body:
        return None
    stripped = body.lstrip()
    # Reject HTML, XML, and JSON API catch-all responses
    if any(t in ctype for t in ("text/html", "application/json", "application/xml", "text/xml")):
        return None
    if stripped[:1] in (b"<", b"{", b"["):
        return None

    is_elf = body[:4] == b"\x7fELF"
    decoded_preview = body.decode("ascii", "ignore").strip() if len(body) <= 256 else ""
    looks_key = bool(KEY_TOKEN_RE.fullmatch(decoded_preview))
    if not (is_elf or looks_key):
        return None

    kind = "exposed ELF binary" if is_elf else "likely exposed GSocket key file"
    return {
        "url": url,
        "status": status,
        "size": len(body),
        "kind": kind,
        "note": f"{kind} — treat as a bearer credential: do NOT download further or validate against GSRN.",
        "sha256": hashlib.sha256(body).hexdigest(),
    }


def scan_remote(targets: list[str], threads: int = 10) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(probe_url, base, p): (base, p) for base in targets for p in REMOTE_PROBE_PATHS}
        for fut in concurrent.futures.as_completed(futures):
            r = fut.result()
            if r:
                results.append(r)
    return results


# ── Agent report mode (gsocket-hunter-cloud) ───────────────

def machine_fingerprint(root: Path, hostname: str) -> str:
    """Stable host identity: sha256(machine-id) when available, else sha256(hostname)."""
    for rel in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
        p = root_join(root, rel)
        if p.is_file():
            mid = read_text(p, 4096).strip()
            if mid:
                return hashlib.sha256(mid.encode()).hexdigest()
    basis = f"root:{root.resolve()}" if root != Path("/") else f"hostname:{hostname}"
    return hashlib.sha256(basis.encode()).hexdigest()


def map_verdict(verdict: str) -> str:
    if verdict.startswith("PROBABLE"):
        return "PROBABLE"
    if verdict.startswith("INVESTIGATE"):
        return "INVESTIGATE"
    if verdict.startswith("WEAK"):
        return "WEAK"
    return "CLEAN"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _clean(d: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if v is not None}


def build_report_payload(findings: dict[str, Any], root: Path) -> dict[str, Any]:
    """Map internal scan findings to the @gsh/shared reportPayloadSchema contract.
    Paths, hashes and metadata only — never file contents, never GS_* values."""
    live = root == Path("/")
    hostname = socket.gethostname() if live else (root.resolve().name or "offline-host")

    net_entries = [
        _clean({"peer": n["peer"], "note": n.get("note")})
        for n in findings.get("network", [])
    ]
    for pf in findings.get("pcap", []):
        net_entries.append(
            _clean({"peer": pf.get("peer") or pf.get("domain") or "pcap", "note": f"[{pf['detector']}] {pf['note']}"})
        )

    return {
        "clientReportId": str(uuid.uuid4()),
        "agentVersion": VERSION,
        "mode": "live-host" if live else "offline-tree",
        "hostname": hostname,
        "machineFingerprint": machine_fingerprint(root, hostname),
        "agentScore": findings["score"],
        "agentVerdict": map_verdict(findings["verdict"]),
        "scannedAt": utc_now_iso(),
        "files": [
            _clean(
                {
                    "path": f["path"],
                    "note": f.get("note"),
                    "sha256": f.get("sha256"),
                    "size": f.get("size"),
                    "isElf": f.get("is_elf"),
                    "gsocketStrings": f.get("gsocket_strings"),
                }
            )
            for f in findings.get("files", [])
        ],
        "persistence": [
            _clean({"surface": p["surface"], "path": p["path"], "markers": p.get("markers")})
            for p in findings.get("persistence", [])
        ],
        "processes": [
            _clean(
                {
                    "pid": p["pid"],
                    "argv0": p["argv0"],
                    "exe": p["exe"],
                    "kernelStyleArgv0": p.get("kernel_style_argv0"),
                    "deletedOrMemfd": p.get("deleted_or_memfd"),
                    "gsEnvNames": p.get("gs_env_names"),
                }
            )
            for p in findings.get("processes", [])
        ],
        "network": net_entries,
        "reasons": findings["reasons"],
    }


def submit_report(payload: dict[str, Any], endpoint: str, api_key: str, max_attempts: int = 3) -> dict[str, Any]:
    url = endpoint.rstrip("/") + "/v1/reports"
    body = json.dumps(payload).encode()
    last_err = None
    for attempt in range(max_attempts):
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={"content-type": "application/json", "x-api-key": api_key},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return {"status": resp.status, "body": json.loads(resp.read() or b"{}")}
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            if 400 <= e.code < 500 and e.code not in (408, 429):
                return {"status": e.code, "error": detail, "fatal": True}
            last_err = f"HTTP {e.code}: {detail}"
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = str(e)
        time.sleep(2**attempt)
    return {"status": 0, "error": last_err, "fatal": False}


# ── Markdown report rendering ──────────────────────────────

def render_markdown_report(findings: dict[str, Any]) -> str:
    lines = [
        f"# GSocket Hunter Report (v{VERSION})",
        "",
        f"- **Host:** `{findings.get('hostname', socket.gethostname())}`",
        f"- **Generated (UTC):** {findings.get('scanned_at', utc_now_iso())}",
        f"- **Mode:** `{findings['mode']}`",
        f"- **Score:** `{findings['score']}`",
        f"- **Verdict:** **{findings['verdict']}**",
        "",
    ]
    if findings.get("reasons"):
        lines.append("## Triggered Signals")
        for r in findings["reasons"]:
            lines.append(f"- {r}")
        lines.append("")

    for sec, title in [
        ("files", "File & ELF Artifacts"),
        ("persistence", "Persistence Surfaces"),
        ("processes", "Process & Memory Checks"),
        ("network", "Network & Socket Checks"),
        ("pcap", "PCAP / TLS-in-TLS & Encrypted Flow Analysis"),
        ("audit", "Auditd Provenance & LotL Analysis"),
        ("ebpf", "eBPF Runtime Telemetry Correlation"),
    ]:
        items = findings.get(sec) or []
        if not items:
            continue
        lines.append(f"## {title} ({len(items)})")
        lines.append("")
        for item in items:
            summary = item.get("path") or item.get("peer") or item.get("domain") or f"pid={item.get('pid')}"
            note = item.get("note", "")
            lines.append(f"- **`{summary}`** — {note}")
        lines.append("")

    lines.append("## Caveats")
    for c in findings.get("caveats", []):
        lines.append(f"- {c}")
    lines.append("")
    return "\n".join(lines)


def render_remote_markdown_report(results: list[dict[str, Any]], targets: list[str]) -> str:
    lines = [
        f"# GSocket Hunter Remote Probe Report (v{VERSION})",
        "",
        f"- **Generated (UTC):** {utc_now_iso()}",
        f"- **Targets Scanned:** `{len(targets)}`",
        f"- **Confirmed Exposures:** `{len(results)}`",
        "",
    ]
    if results:
        lines.append("## Confirmed Exposures")
        for r in results:
            lines.append(
                f"- **`{r['url']}`** ({r['size']} bytes, {r.get('kind', 'key file')}, `sha256:{r['sha256'][:16]}...`) — {r['note']}"
            )
        lines.append("")
    else:
        lines.append("No exposed GSocket key files or binaries detected across probed paths.")
        lines.append("")
    lines.append("## Caveats")
    lines.append("- Remote probe uses HTTP/HTTPS GET requests only; never validate recovered secrets against GSRN.")
    lines.append("- Treat any confirmed key file as a live bearer credential and remediate the target host.")
    lines.append("")
    return "\n".join(lines)


# ── Standalone HTML forensic dossier rendering ─────────────

_SVG_ICONS: dict[str, str] = {
    "print": '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><path d="M4.5 5.5V2.2h7v3.3"/><path d="M4.5 11.5H2V5.5h12v6h-2.5"/><rect x="4.5" y="9" width="7" height="4.8"/></svg>',
    "copy": '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><rect x="5.5" y="5.5" width="8.5" height="8.5"/><path d="M10.5 5.5V2H2v8.5h3.5"/></svg>',
    "theme": '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="8" cy="8" r="5.5"/><path d="M8 2.5v11a5.5 5.5 0 0 0 0-11Z" fill="currentColor" stroke="none"/></svg>',
    "search": '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="square" aria-hidden="true"><circle cx="7" cy="7" r="4.5"/><path d="m14 14-3.4-3.4"/></svg>',
    "plus": '<svg class="ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="square" aria-hidden="true"><path d="M8 3.2v9.6M3.2 8h9.6"/></svg>',
}

_PLANE_META: list[tuple[str, str]] = [
    ("files", "Files & ELF"),
    ("persistence", "Persistence"),
    ("processes", "Processes"),
    ("network", "Network"),
    ("pcap", "PCAP / TLS"),
    ("audit", "Auditd"),
    ("ebpf", "eBPF"),
]

_VERDICT_GUIDANCE: dict[str, str] = {
    "PROBABLE": "Composite score meets or exceeds the 80-point probable backdoor threshold. Preserve volatile evidence before terminating processes or rotating credentials.",
    "INVESTIGATE": "Multiple correlated GSocket signals crossed the 50-point investigation threshold. Inspect the triggered evidence rows and verify operator authorization.",
    "WEAK": "Low-weight or isolated signals were recorded below the investigation threshold. Review manually in host context before taking containment action.",
    "CLEAN": "No GSocket deployment artifacts, disguised processes, or active relay connections were observed across the enabled detection planes.",
}


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    return json.dumps(obj, indent=2).replace("</", "<\\/")


def _infer_reason_plane(reason: str) -> str:
    low = reason.lower()
    if low.startswith("pcap "):
        return "pcap"
    if low.startswith("auditd "):
        return "audit"
    if low.startswith("ebpf "):
        return "ebpf"
    if low.startswith("pid "):
        return "processes"
    if any(k in low for k in ("relay", "port 7350", "outbound 443", "tor socks", "orphan")):
        return "network"
    if any(k in low for k in ("persistence", "ld_preload")):
        return "persistence"
    return "files"


def _copy_action(value: str, label: str = "Copy") -> str:
    return (
        f'<button type="button" class="micro-act" data-copy="{_esc(value)}" '
        f'aria-label="{_esc(label)}"><span>{_esc(label)}</span></button>'
    )


def _html_document_css() -> str:
    return """
:root {
  --paper: #f5f3ee;
  --paper: oklch(0.968 0.006 85);
  --surface-sub: #ece9e1;
  --surface-sub: oklch(0.936 0.008 85);
  --surface-hover: #e5e1d7;
  --surface-hover: oklch(0.91 0.01 85);
  --ink: #181715;
  --ink: oklch(0.175 0.006 60);
  --ink-2: #54514b;
  --ink-2: oklch(0.43 0.008 60);
  --ink-3: #736f67;
  --ink-3: oklch(0.54 0.008 60);
  --rule: #d5d0c5;
  --rule: oklch(0.84 0.01 80);
  --rule-strong: #23221f;
  --rule-strong: oklch(0.22 0.006 60);
  --focus: #181715;
  --state: #186947;
  --state: oklch(0.42 0.115 155);
  --state-wash: #e5f2ec;
  --state-wash: oklch(0.942 0.02 155);
  --state-ink: #135238;
  --state-ink: oklch(0.35 0.1 155);
  --sev-high: #b82914;
  --sev-high: oklch(0.49 0.195 27);
  --sev-high-bg: #fae9e5;
  --sev-high-bg: oklch(0.94 0.028 27);
  --sev-med: #9a4b06;
  --sev-med: oklch(0.50 0.145 62);
  --sev-med-bg: #f8efe0;
  --sev-med-bg: oklch(0.945 0.028 65);
  --sev-low: #2653a8;
  --sev-low: oklch(0.45 0.13 255);
  --sev-low-bg: #eaeff8;
  --sev-low-bg: oklch(0.94 0.018 255);
  --font-sans: "Helvetica Neue", "Segoe UI", system-ui, -apple-system, sans-serif;
  --font-mono: "Cascadia Mono", "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace;
}

body.state-PROBABLE {
  --state: #c93119;
  --state: oklch(0.51 0.195 27);
  --state-wash: #fae9e5;
  --state-wash: oklch(0.94 0.028 27);
  --state-ink: #9c220f;
  --state-ink: oklch(0.42 0.175 27);
}

body.state-INVESTIGATE {
  --state: #b55a09;
  --state: oklch(0.54 0.15 62);
  --state-wash: #f8efe0;
  --state-wash: oklch(0.948 0.026 65);
  --state-ink: #8a4305;
  --state-ink: oklch(0.44 0.13 62);
}

body.state-WEAK {
  --state: #2653a8;
  --state: oklch(0.45 0.13 255);
  --state-wash: #eaeff8;
  --state-wash: oklch(0.942 0.018 255);
  --state-ink: #1d4085;
  --state-ink: oklch(0.38 0.115 255);
}

[data-theme="dark"] {
  --paper: #121417;
  --paper: oklch(0.155 0.006 250);
  --surface-sub: #1a1d22;
  --surface-sub: oklch(0.20 0.007 250);
  --surface-hover: #22262d;
  --surface-hover: oklch(0.24 0.008 250);
  --ink: #ece9e1;
  --ink: oklch(0.925 0.008 85);
  --ink-2: #b1ada3;
  --ink-2: oklch(0.74 0.008 85);
  --ink-3: #8a867e;
  --ink-3: oklch(0.61 0.008 85);
  --rule: #2c313a;
  --rule: oklch(0.29 0.008 250);
  --rule-strong: #c8c4b9;
  --rule-strong: oklch(0.80 0.008 85);
  --focus: #ece9e1;
  --state: #4dc48f;
  --state: oklch(0.72 0.13 155);
  --state-wash: #162921;
  --state-wash: oklch(0.22 0.032 155);
  --state-ink: #86e3b8;
  --state-ink: oklch(0.83 0.1 155);
  --sev-high: #f2745e;
  --sev-high: oklch(0.70 0.175 27);
  --sev-high-bg: #311a16;
  --sev-high-bg: oklch(0.23 0.045 27);
  --sev-med: #ebb055;
  --sev-med: oklch(0.76 0.135 68);
  --sev-med-bg: #2e2415;
  --sev-med-bg: oklch(0.23 0.035 65);
  --sev-low: #80a8f2;
  --sev-low: oklch(0.72 0.125 250);
  --sev-low-bg: #172236;
  --sev-low-bg: oklch(0.22 0.035 255);
}

[data-theme="dark"] body.state-PROBABLE {
  --state: #f26850;
  --state: oklch(0.68 0.185 27);
  --state-wash: #311a16;
  --state-wash: oklch(0.23 0.045 27);
  --state-ink: #fca899;
  --state-ink: oklch(0.80 0.12 27);
}

[data-theme="dark"] body.state-INVESTIGATE {
  --state: #ebb055;
  --state: oklch(0.76 0.135 68);
  --state-wash: #2e2415;
  --state-wash: oklch(0.23 0.035 65);
  --state-ink: #f7ce8b;
  --state-ink: oklch(0.85 0.10 68);
}

[data-theme="dark"] body.state-WEAK {
  --state: #80a8f2;
  --state: oklch(0.72 0.125 250);
  --state-wash: #172236;
  --state-wash: oklch(0.22 0.035 255);
  --state-ink: #b2ccfa;
  --state-ink: oklch(0.84 0.09 250);
}

*, *::before, *::after { box-sizing: border-box; }

html {
  font-size: 16px;
  scroll-behavior: smooth;
}

body {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 0.95rem;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}

::selection {
  background: var(--state-wash);
  color: var(--ink);
}

:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 2px;
}

code, pre, .mono {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}

.num { font-variant-numeric: tabular-nums; }
.ico { width: 0.95rem; height: 0.95rem; flex-shrink: 0; display: inline-block; vertical-align: -0.14em; }

/* Full-bleed top signal bar */
.signal-stripe {
  height: 4px;
  width: 100%;
  background: var(--state);
}

.page {
  max-width: 1180px;
  margin: 0 auto;
  padding: 0 2rem 4rem;
}

/* Frameless Swiss top utility bar */
.topbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem 1.5rem;
  padding: 1rem 0;
  border-bottom: 1px solid var(--rule);
}

.brand-mark {
  display: inline-flex;
  align-items: baseline;
  gap: 0.65rem;
}

.brand-name {
  font-weight: 700;
  font-size: 0.95rem;
  letter-spacing: -0.015em;
  color: var(--ink);
}

.brand-ver {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  color: var(--ink-3);
}

.util-strip {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
}

.util-btn {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  padding: 0.35rem 0.75rem;
  border: 0;
  background: transparent;
  color: var(--ink-2);
  font-family: var(--font-sans);
  font-size: 0.82rem;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 150ms ease, color 150ms ease;
}

.util-btn + .util-btn {
  border-left: 1px solid var(--rule);
}

.util-btn:hover {
  background: var(--surface-sub);
  color: var(--ink);
}

.util-btn.copied {
  color: var(--state-ink);
  background: var(--state-wash);
}

/* Asymmetric Dossier Verdict & Calibrated Score Instrument */
.dossier-head {
  display: grid;
  grid-template-columns: minmax(0, 1.75fr) minmax(0, 1fr);
  border-bottom: 2px solid var(--rule-strong);
}

.verdict-col {
  padding: 2rem 2.25rem 1.75rem 0;
  border-right: 1px solid var(--rule);
}

.verdict-title-row {
  display: flex;
  align-items: flex-start;
  gap: 0.85rem;
}

.state-block {
  width: 14px;
  height: 14px;
  margin-top: 0.42rem;
  background: var(--state);
  flex-shrink: 0;
}

.verdict-col h1 {
  margin: 0;
  font-size: 1.85rem;
  font-weight: 650;
  letter-spacing: -0.03em;
  line-height: 1.15;
  text-wrap: balance;
  color: var(--ink);
}

.verdict-lead {
  margin: 0.85rem 0 0;
  max-width: 62ch;
  color: var(--ink-2);
  font-size: 0.94rem;
  text-wrap: pretty;
}

.specimen-grid {
  display: grid;
  grid-template-columns: minmax(0, 1.15fr) minmax(0, 0.75fr) minmax(0, 1.55fr) minmax(0, 0.85fr);
  margin-top: 1.6rem;
  padding-top: 0.9rem;
  border-top: 1px solid var(--rule);
  gap: 0.75rem 1.25rem;
}

.spec-cell dt {
  font-size: 0.72rem;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--ink-3);
  margin: 0 0 0.2rem;
}

.spec-cell dd {
  margin: 0;
  font-family: var(--font-mono);
  font-size: 0.82rem;
  color: var(--ink);
  word-break: break-word;
}

/* Right instrument column */
.score-col {
  padding: 2rem 0 1.75rem 2.25rem;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 1.25rem;
}

.score-top {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 1rem;
}

.score-figure {
  font-family: var(--font-mono);
  font-size: 3.25rem;
  font-weight: 700;
  line-height: 1;
  letter-spacing: -0.04em;
  color: var(--state);
  font-variant-numeric: tabular-nums;
}

.score-denom {
  font-family: var(--font-mono);
  font-size: 0.82rem;
  color: var(--ink-2);
  text-align: right;
  line-height: 1.35;
}

/* Vernier threshold ruler */
.vernier {
  position: relative;
  padding-top: 0.8rem;
}

.vernier-needle {
  position: absolute;
  top: 0;
  width: 0;
  height: 0;
  border-left: 5px solid transparent;
  border-right: 5px solid transparent;
  border-top: 7px solid var(--state);
  transform: translateX(-50%);
}

.vernier-rail {
  position: relative;
  height: 8px;
  background: var(--surface-sub);
  border-top: 1px solid var(--rule);
  border-bottom: 1px solid var(--rule);
}

.vernier-fill {
  height: 100%;
  background: var(--state);
}

.vernier-marks {
  position: relative;
  height: 1.5rem;
  margin-top: 0.35rem;
  font-family: var(--font-mono);
  font-size: 0.72rem;
  color: var(--ink-3);
}

.vernier-mark {
  position: absolute;
  top: 0;
  transform: translateX(-50%);
  white-space: nowrap;
}

.vernier-mark::before {
  content: "";
  position: absolute;
  top: -0.42rem;
  left: 50%;
  width: 1px;
  height: 0.36rem;
  background: var(--rule-strong);
}

.vernier-mark.at-zero { left: 0; transform: none; }
.vernier-mark.at-zero::before { left: 0; }
.vernier-mark.at-end { right: 0; left: auto; transform: none; }
.vernier-mark.at-end::before { left: auto; right: 0; }

/* 7-Plane Detection Matrix Strip */
.plane-matrix {
  display: grid;
  grid-template-columns: repeat(7, minmax(0, 1fr));
  border-bottom: 1px solid var(--rule);
}

.plane-cell {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
  padding: 0.9rem 0.85rem;
  border: 0;
  border-right: 1px solid var(--rule);
  border-bottom: 2px solid transparent;
  background: transparent;
  text-align: left;
  font-family: var(--font-sans);
  color: var(--ink);
  transition: background-color 150ms ease, border-color 150ms ease;
}

.plane-cell:last-child { border-right: 0; }

.plane-cell.is-quiet {
  color: var(--ink-3);
}

button.plane-cell {
  cursor: pointer;
}

button.plane-cell:hover {
  background: var(--surface-sub);
}

button.plane-cell[aria-pressed="true"] {
  background: var(--state-wash);
  border-bottom-color: var(--state);
}

.plane-label {
  font-size: 0.76rem;
  font-weight: 600;
  color: var(--ink-2);
}

.plane-cell.is-quiet .plane-label { color: var(--ink-3); font-weight: 500; }

.plane-nums {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 0.4rem;
  font-family: var(--font-mono);
}

.plane-cnt {
  font-size: 1.15rem;
  font-weight: 700;
  line-height: 1.2;
}

.plane-pts {
  font-size: 0.75rem;
  font-weight: 600;
  color: var(--state-ink);
}

.plane-cell.is-quiet .plane-cnt { font-weight: 500; font-size: 0.95rem; }

/* Streamlined Filter Strip (tabs + bottom-bordered search) */
.filter-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 1rem 1.5rem;
  margin-top: 2rem;
  padding-bottom: 0.6rem;
  border-bottom: 1px solid var(--rule);
}

.tab-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.25rem 1.25rem;
}

.tab-btn {
  padding: 0.35rem 0 0.55rem;
  margin-bottom: -0.65rem;
  border: 0;
  border-bottom: 2px solid transparent;
  background: transparent;
  color: var(--ink-2);
  font-family: var(--font-sans);
  font-size: 0.85rem;
  font-weight: 500;
  cursor: pointer;
  transition: color 150ms ease, border-color 150ms ease;
}

.tab-btn:hover { color: var(--ink); }
.tab-btn[aria-pressed="true"] {
  color: var(--ink);
  font-weight: 650;
  border-bottom-color: var(--rule-strong);
}

.search-group {
  display: flex;
  align-items: center;
  gap: 0.85rem;
  margin-left: auto;
}

.search-box {
  position: relative;
  display: flex;
  align-items: center;
  width: 300px;
  max-width: 100%;
}

.search-box .ico {
  position: absolute;
  left: 0;
  color: var(--ink-3);
  pointer-events: none;
}

.search-field {
  width: 100%;
  padding: 0.35rem 0.25rem 0.35rem 1.5rem;
  border: 0;
  border-bottom: 1px solid var(--rule-strong);
  background: transparent;
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 0.86rem;
}

.search-field::placeholder { color: var(--ink-3); }
.search-field:focus { outline: none; border-bottom-color: var(--state); }

.match-note {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  color: var(--ink-3);
}

/* Editorial Evidence Sections */
.report-sec {
  margin-top: 2.75rem;
}

.sec-header {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 0.5rem 1rem;
  padding-bottom: 0.65rem;
  border-bottom: 2px solid var(--rule-strong);
}

.sec-header h2 {
  margin: 0;
  font-size: 1.15rem;
  font-weight: 650;
  letter-spacing: -0.02em;
  color: var(--ink);
}

.sec-meta {
  font-family: var(--font-mono);
  font-size: 0.78rem;
  color: var(--ink-3);
}

/* Hairline Ledger Tables */
.table-wrap {
  overflow-x: auto;
}

table.ledger {
  width: 100%;
  border-collapse: collapse;
  text-align: left;
  font-size: 0.86rem;
}

table.ledger th {
  padding: 0.65rem 0.85rem 0.55rem 0;
  font-size: 0.72rem;
  font-weight: 650;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--ink-3);
  border-bottom: 1px solid var(--rule);
  white-space: nowrap;
}

table.ledger th.num-col,
table.ledger td.num-col {
  text-align: right;
  padding-right: 0;
}

table.ledger td {
  padding: 0.8rem 0.85rem 0.8rem 0;
  border-bottom: 1px solid var(--rule);
  vertical-align: top;
  color: var(--ink);
}

table.ledger tbody tr:hover td {
  background: var(--surface-sub);
}

.code-cell {
  font-family: var(--font-mono);
  font-size: 0.81rem;
  word-break: break-word;
}

.sub-line {
  display: block;
  margin-top: 0.18rem;
  font-family: var(--font-mono);
  font-size: 0.74rem;
  color: var(--ink-3);
}

.note-cell {
  color: var(--ink-2);
  max-width: 48ch;
  text-wrap: pretty;
}

.pts-cell {
  font-family: var(--font-mono);
  font-weight: 700;
  color: var(--state-ink);
  white-space: nowrap;
}

.plane-tag {
  font-family: var(--font-mono);
  font-size: 0.72rem;
  font-weight: 600;
  letter-spacing: 0.03em;
  text-transform: uppercase;
  color: var(--ink-2);
  white-space: nowrap;
}

/* Sharp Swiss micro-flags (no bloated pills) */
.flag-list {
  display: flex;
  flex-wrap: wrap;
  gap: 0.35rem;
}

.flag {
  display: inline-block;
  padding: 0.12rem 0.42rem;
  border-radius: 2px;
  font-family: var(--font-mono);
  font-size: 0.73rem;
  font-weight: 600;
  background: var(--surface-sub);
  color: var(--ink-2);
  white-space: nowrap;
}

.flag.sev-high { background: var(--sev-high-bg); color: var(--sev-high); }
.flag.sev-medium { background: var(--sev-med-bg); color: var(--sev-med); }
.flag.sev-low { background: var(--sev-low-bg); color: var(--sev-low); }

/* Quiet inline micro-actions */
.micro-act {
  display: inline-flex;
  align-items: center;
  margin-left: 0.45rem;
  padding: 0.08rem 0.35rem;
  border: 0;
  border-bottom: 1px solid var(--rule-strong);
  background: transparent;
  color: var(--ink-2);
  font-family: var(--font-sans);
  font-size: 0.72rem;
  font-weight: 600;
  cursor: pointer;
  transition: color 150ms ease, background-color 150ms ease;
}

.micro-act:hover {
  background: var(--surface-hover);
  color: var(--ink);
}

.micro-act.copied {
  color: var(--state-ink);
  border-bottom-color: var(--state);
}

/* Empty & clean notices */
.notice-band {
  padding: 1.25rem 0 0.25rem;
}

.notice-band p {
  margin: 0;
  max-width: 68ch;
  color: var(--ink-2);
  font-size: 0.92rem;
  text-wrap: pretty;
}

.hidden { display: none !important; }

/* Operational caveats prose */
.caveat-list {
  margin: 1rem 0 0;
  padding-left: 1.15rem;
  max-width: 68ch;
  display: flex;
  flex-direction: column;
  gap: 0.5rem;
  color: var(--ink-2);
  font-size: 0.9rem;
  text-wrap: pretty;
}

/* Raw JSON hairline disclosure */
details.raw-block {
  margin-top: 2.75rem;
  border-top: 1px solid var(--rule-strong);
  border-bottom: 1px solid var(--rule);
}

details.raw-block summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0.9rem 0;
  cursor: pointer;
  font-weight: 600;
  font-size: 0.9rem;
  list-style: none;
  color: var(--ink);
}

details.raw-block summary::-webkit-details-marker { display: none; }
details.raw-block[open] summary .toggle-ico { transform: rotate(45deg); }
.toggle-ico { transition: transform 150ms ease; color: var(--ink-2); }

.json-pre {
  margin: 0 0 1.25rem;
  padding: 1rem 1.1rem;
  background: var(--surface-sub);
  border: 1px solid var(--rule);
  overflow-x: auto;
  font-size: 0.78rem;
  line-height: 1.5;
  max-height: 480px;
}

/* Colophon footer */
footer.colophon {
  margin-top: 3rem;
  padding-top: 1rem;
  border-top: 1px solid var(--rule);
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 0.5rem 1.5rem;
  font-size: 0.78rem;
  color: var(--ink-3);
}

@media (max-width: 960px) {
  .page { padding: 0 1.25rem 3rem; }
  .dossier-head { grid-template-columns: minmax(0, 1fr); }
  .verdict-col { padding: 1.5rem 0 1.25rem; border-right: 0; border-bottom: 1px solid var(--rule); }
  .score-col { padding: 1.25rem 0 1.5rem; }
  .specimen-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .plane-matrix { grid-template-columns: repeat(4, minmax(0, 1fr)); }
  .plane-cell { border-bottom: 1px solid var(--rule); }
}

@media (max-width: 560px) {
  .page { padding: 0 1rem 2.5rem; }
  .verdict-col h1 { font-size: 1.45rem; }
  .score-figure { font-size: 2.5rem; }
  .plane-matrix { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .plane-matrix .plane-cell:nth-child(2n) { border-right: 0; }
  .plane-matrix .plane-cell:last-child { grid-column: 1 / -1; border-right: 0; }
  .vernier-mark .mark-lbl { display: none; }
  .search-group { width: 100%; margin-left: 0; }
  .search-box { width: 100%; }
}

@media print {
  body { background: #ffffff; color: #111111; font-size: 10.5pt; }
  .page { max-width: none; padding: 0; }
  .util-strip, .filter-strip, .micro-act, details.raw-block { display: none !important; }
  .report-sec { break-inside: avoid-page; margin-top: 1.75rem; }
  tr { break-inside: avoid; }
}
""".strip()


def _html_document_js() -> str:
    return """
(function () {
  const root = document.documentElement;
  const themeBtn = document.getElementById("theme-toggle");
  const printBtn = document.getElementById("print-report");
  const copyJsonBtn = document.getElementById("copy-json-btn");
  const searchInput = document.getElementById("evidence-search");
  const resetBtn = document.getElementById("reset-filters");
  const filterBtns = Array.from(document.querySelectorAll("[data-filter-plane]"));
  const filterableRows = Array.from(document.querySelectorAll("[data-plane]"));
  const filterEmpty = document.getElementById("filter-empty-state");
  const liveCount = document.getElementById("filter-match-count");

  let activePlane = "all";

  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      themeBtn.setAttribute("aria-pressed", String(next === "dark"));
      const lbl = themeBtn.querySelector("span");
      if (lbl) lbl.textContent = next === "dark" ? "Daylight" : "Night";
    });
  }

  if (printBtn) {
    printBtn.addEventListener("click", () => window.print());
  }

  function copyText(text, btn) {
    const done = () => {
      btn.classList.add("copied");
      const span = btn.querySelector("span");
      const prev = span ? span.textContent : "";
      if (span) span.textContent = "Copied";
      setTimeout(() => {
        btn.classList.remove("copied");
        if (span) span.textContent = prev;
      }, 1300);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => {});
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); done(); } catch (_) {}
      document.body.removeChild(ta);
    }
  }

  if (copyJsonBtn) {
    copyJsonBtn.addEventListener("click", () => {
      const el = document.getElementById("raw-findings-json");
      if (el) copyText(el.textContent || "", copyJsonBtn);
    });
  }

  document.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-copy]");
    if (btn) copyText(btn.getAttribute("data-copy") || "", btn);
  });

  function applyFilters() {
    const q = (searchInput ? searchInput.value : "").trim().toLowerCase();
    let visibleCount = 0;
    for (const row of filterableRows) {
      const plane = row.getAttribute("data-plane") || "";
      const text = (row.textContent || "").toLowerCase();
      const matchPlane = activePlane === "all" || plane === activePlane;
      const matchText = !q || text.includes(q);
      const show = matchPlane && matchText;
      row.classList.toggle("hidden", !show);
      if (show) visibleCount += 1;
    }
    if (filterEmpty) {
      filterEmpty.classList.toggle("hidden", visibleCount > 0 || filterableRows.length === 0);
    }
    if (liveCount) {
      liveCount.textContent = q || activePlane !== "all"
        ? visibleCount + " matching"
        : "";
    }
  }

  for (const btn of filterBtns) {
    btn.addEventListener("click", () => {
      const clicked = btn.getAttribute("data-filter-plane") || "all";
      activePlane = clicked === activePlane && clicked !== "all" ? "all" : clicked;
      for (const b of filterBtns) {
        b.setAttribute("aria-pressed", String(b.getAttribute("data-filter-plane") === activePlane));
      }
      applyFilters();
      const targetSec = btn.getAttribute("data-jump-sec");
      if (targetSec && activePlane !== "all") {
        const node = document.getElementById(targetSec);
        if (node) node.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
  }

  if (searchInput) searchInput.addEventListener("input", applyFilters);
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      activePlane = "all";
      if (searchInput) searchInput.value = "";
      for (const b of filterBtns) {
        b.setAttribute("aria-pressed", String(b.getAttribute("data-filter-plane") === "all"));
      }
      applyFilters();
    });
  }
})();
""".strip()


def render_html_report(findings: dict[str, Any]) -> str:
    """Render a self-contained, offline-safe, XSS-escaped Swiss forensic HTML dossier."""
    score = int(findings.get("score", 0))
    verdict = str(findings.get("verdict", "NO SIGNIFICANT FINDINGS"))
    vcode = map_verdict(verdict)
    scanned_at = str(findings.get("scanned_at") or utc_now_iso())
    mode = str(findings.get("mode", "unknown"))
    hostname = str(findings.get("hostname") or socket.gethostname())
    reasons: list[str] = list(findings.get("reasons") or [])
    caveats: list[str] = list(findings.get("caveats") or [])

    breakdown: dict[str, int] = dict(findings.get("score_breakdown") or {})
    signal_rows_data: list[dict[str, Any]] = list(findings.get("signals") or [])
    if not breakdown or (reasons and not signal_rows_data):
        _, _, _, calc_bd, calc_sigs = score_host_detailed(findings)
        if not breakdown:
            breakdown = calc_bd
        if not signal_rows_data:
            signal_rows_data = calc_sigs or [
                {"plane": _infer_reason_plane(r), "points": None, "reason": r} for r in reasons
            ]

    ruler_max = max(120, score)
    fill_pct = min(100.0, (score / ruler_max) * 100.0) if ruler_max else 0.0
    t15 = (15 / ruler_max) * 100.0
    t50 = (50 / ruler_max) * 100.0
    t80 = (80 / ruler_max) * 100.0

    plane_labels = dict(_PLANE_META)
    matrix_cells: list[str] = []
    for key, label in _PLANE_META:
        cnt = len(findings.get(key) or [])
        pts = int(breakdown.get(key, 0))
        if cnt > 0 or pts > 0:
            pts_str = f"+{pts}" if pts > 0 else "0"
            matrix_cells.append(
                f'<button type="button" class="plane-cell" data-filter-plane="{key}" '
                f'data-jump-sec="sec-{key}" aria-pressed="false">'
                f'<span class="plane-label">{_esc(label)}</span>'
                f'<span class="plane-nums"><span class="plane-cnt">{cnt}</span>'
                f'<span class="plane-pts">{pts_str} pts</span></span>'
                f"</button>"
            )
        else:
            matrix_cells.append(
                f'<div class="plane-cell is-quiet">'
                f'<span class="plane-label">{_esc(label)}</span>'
                f'<span class="plane-nums"><span class="plane-cnt">0</span></span>'
                f"</div>"
            )

    sections_html: list[str] = []

    # Triggered Signals Ledger
    if signal_rows_data:
        rows = []
        for s in signal_rows_data:
            pl = str(s.get("plane") or _infer_reason_plane(str(s.get("reason", ""))))
            pts = s.get("points")
            pts_html = f"+{pts}" if isinstance(pts, int) else "—"
            rows.append(
                f'<tr data-plane="{_esc(pl)}">'
                f'<td><span class="plane-tag">{_esc(plane_labels.get(pl, pl))}</span></td>'
                f'<td class="code-cell">{_esc(s.get("reason", ""))}</td>'
                f'<td class="num-col pts-cell">{pts_html}</td>'
                f"</tr>"
            )
        sections_html.append(
            '<section id="sec-signals" class="report-sec">'
            '<div class="sec-header"><h2>Triggered Signals</h2>'
            f'<span class="sec-meta num">{len(signal_rows_data)} signal(s) · {score} pts total</span></div>'
            '<div class="table-wrap"><table class="ledger"><thead><tr>'
            '<th>Plane</th><th>Signal</th><th class="num-col">Weight</th>'
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )
    else:
        sections_html.append(
            '<section id="sec-signals" class="report-sec">'
            '<div class="sec-header"><h2>Triggered Signals</h2><span class="sec-meta num">0 signals · 0 pts</span></div>'
            '<div class="notice-band"><p>All enabled detection planes completed with zero findings. '
            "Review the caveats below for dormant-implant and container-namespace scope limits.</p></div></section>"
        )

    # Files & ELF Artifacts
    files = findings.get("files") or []
    if files:
        rows = []
        for f in files:
            flags = []
            if f.get("gsocket_strings"):
                flags.append('<span class="flag sev-high">GSocket Strings</span>')
            if f.get("capability_cluster"):
                flags.append('<span class="flag sev-high">SRP+PTY Cluster</span>')
            if f.get("packed_suspected"):
                flags.append('<span class="flag sev-medium">Packed ELF</span>')
            if f.get("is_elf"):
                ent = f.get("elf_entropy")
                ent_s = f" H={ent}" if ent is not None else ""
                flags.append(f'<span class="flag">ELF{_esc(ent_s)}</span>')
            sha = f.get("sha256") or ""
            sha_html = (
                f'<span class="code-cell">{_esc(sha[:16])}...</span>{_copy_action(sha, "Copy SHA")}'
                if sha
                else '<span class="note-cell">—</span>'
            )
            details = f.get("note", "")
            if f.get("gsocket_strings"):
                details += " — Strings: " + ", ".join(f["gsocket_strings"])
            rows.append(
                f'<tr data-plane="files">'
                f'<td class="code-cell">{_esc(f.get("path", ""))}{_copy_action(str(f.get("path", "")), "Copy")}</td>'
                f'<td><div class="flag-list">{"".join(flags) or "<span class=flag>Artifact</span>"}</div></td>'
                f'<td class="mono num">{_esc(f.get("size", "—"))}</td>'
                f"<td>{sha_html}</td>"
                f'<td class="note-cell">{_esc(details)}</td>'
                f"</tr>"
            )
        sections_html.append(
            '<section id="sec-files" class="report-sec">'
            f'<div class="sec-header"><h2>File &amp; ELF Artifacts</h2><span class="sec-meta num">{len(files)} finding(s)</span></div>'
            '<div class="table-wrap"><table class="ledger"><thead><tr>'
            "<th>Path</th><th>Classification</th><th>Bytes</th><th>SHA-256</th><th>Analysis</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )

    # Persistence Surfaces
    persistence = findings.get("persistence") or []
    if persistence:
        rows = []
        for p in persistence:
            conf = str(p.get("confidence", "medium"))
            sev_cls = "sev-high" if conf == "high" else "sev-medium"
            markers = ", ".join(p.get("markers") or [])
            rows.append(
                f'<tr data-plane="persistence">'
                f'<td class="code-cell">{_esc(p.get("path", ""))}</td>'
                f'<td><span class="flag">{_esc(p.get("surface", ""))}</span></td>'
                f'<td><span class="flag {sev_cls}">{_esc(conf.upper())}</span></td>'
                f'<td class="code-cell">{_esc(markers)}</td>'
                f"</tr>"
            )
        sections_html.append(
            '<section id="sec-persistence" class="report-sec">'
            f'<div class="sec-header"><h2>Persistence Surfaces</h2><span class="sec-meta num">{len(persistence)} finding(s)</span></div>'
            '<div class="table-wrap"><table class="ledger"><thead><tr>'
            "<th>Path</th><th>Surface</th><th>Confidence</th><th>Matched Markers</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )

    # Processes & Memory
    processes = findings.get("processes") or []
    if processes:
        rows = []
        for p in processes:
            flags = []
            if p.get("kernel_style_argv0"):
                flags.append('<span class="flag sev-high">Bracketed argv0</span>')
            if p.get("daemon_masquerade"):
                flags.append('<span class="flag sev-high">Daemon Masquerade</span>')
            if p.get("memfd_exec"):
                flags.append('<span class="flag sev-high">memfd Fileless</span>')
            elif p.get("deleted_exec"):
                cls = "sev-low" if p.get("deleted_package_binary") else "sev-high"
                lbl = "Deleted (Pkg)" if p.get("deleted_package_binary") else "Deleted Exe"
                flags.append(f'<span class="flag {cls}">{lbl}</span>')
            if p.get("gs_env_names"):
                flags.append(f'<span class="flag sev-high">Env: {_esc(", ".join(p["gs_env_names"]))}</span>')
            if p.get("pty_outbound_shell"):
                flags.append('<span class="flag sev-high">PTY + Outbound Socket</span>')
            if p.get("ld_preload_suspicious") or p.get("maps_gsocket_dso"):
                flags.append('<span class="flag sev-high">LD_PRELOAD / DSO</span>')
            if p.get("exe_gsocket_strings"):
                flags.append('<span class="flag sev-high">GSocket Strings in Exe</span>')
            if p.get("spawned_shells"):
                flags.append('<span class="flag sev-medium">Spawned Shell</span>')
            rows.append(
                f'<tr data-plane="processes">'
                f'<td class="mono num">{_esc(p.get("pid"))}<span class="sub-line">ppid {_esc(p.get("ppid", "?"))}</span></td>'
                f'<td class="mono">{_esc(p.get("user", "—"))}</td>'
                f'<td class="code-cell">{_esc(p.get("argv0", ""))}<span class="sub-line">comm: {_esc(p.get("comm", ""))}</span></td>'
                f'<td class="code-cell">{_esc(p.get("exe", ""))}</td>'
                f'<td><div class="flag-list">{"".join(flags)}</div></td>'
                f"</tr>"
            )
        sections_html.append(
            '<section id="sec-processes" class="report-sec">'
            f'<div class="sec-header"><h2>Process &amp; Memory Checks</h2><span class="sec-meta num">{len(processes)} finding(s)</span></div>'
            '<div class="table-wrap"><table class="ledger"><thead><tr>'
            "<th>PID</th><th>User</th><th>Reported argv0 / comm</th><th>Ground-Truth exe</th><th>Indicators</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )

    # Network & Sockets
    network = findings.get("network") or []
    if network:
        rows = []
        for n in network:
            sev = "sev-high" if n.get("category") in ("gsrn_relay", "gsrn_port_7350") or n.get("orphan_socket") else "sev-medium"
            rows.append(
                f'<tr data-plane="network">'
                f'<td class="code-cell">{_esc(n.get("peer", ""))}</td>'
                f'<td><span class="flag {sev}">{_esc(n.get("category", "relay"))}</span></td>'
                f'<td class="mono num">{_esc(n.get("pid", "—"))}</td>'
                f'<td class="code-cell">{_esc(n.get("exe", "—"))}</td>'
                f'<td class="note-cell">{_esc(n.get("note", ""))}</td>'
                f"</tr>"
            )
        sections_html.append(
            '<section id="sec-network" class="report-sec">'
            f'<div class="sec-header"><h2>Network &amp; Socket Checks</h2><span class="sec-meta num">{len(network)} finding(s)</span></div>'
            '<div class="table-wrap"><table class="ledger"><thead><tr>'
            "<th>Remote Peer</th><th>Category</th><th>PID</th><th>Executable</th><th>Context</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )

    # PCAP / TLS-in-TLS & Encrypted Flow
    pcap = findings.get("pcap") or []
    if pcap:
        rows = []
        for pf in pcap:
            sev = f'sev-{pf.get("severity", "medium")}'
            meta_parts = []
            if pf.get("ja4"):
                meta_parts.append(f"JA4={pf['ja4']}")
            if pf.get("sni"):
                meta_parts.append(f"SNI={pf['sni']}")
            if pf.get("srp_ciphers"):
                meta_parts.append("SRP=" + ",".join(pf["srp_ciphers"]))
            if pf.get("median_iat_sec") is not None:
                meta_parts.append(f"IAT={pf['median_iat_sec']}s (MAD/med={pf.get('mad_ratio')})")
            if pf.get("echo_pairs") is not None:
                meta_parts.append(f"echo_pairs={pf['echo_pairs']}, small_ratio={pf.get('small_packet_ratio')}")
            rows.append(
                f'<tr data-plane="pcap">'
                f'<td><span class="flag {_esc(sev)}">{_esc(pf.get("detector", ""))}</span></td>'
                f'<td class="code-cell">{_esc(pf.get("domain") or pf.get("peer") or "")}</td>'
                f'<td class="code-cell">{_esc("; ".join(meta_parts) or "—")}</td>'
                f'<td class="note-cell">{_esc(pf.get("note", ""))}</td>'
                f"</tr>"
            )
        sections_html.append(
            '<section id="sec-pcap" class="report-sec">'
            f'<div class="sec-header"><h2>PCAP / TLS-in-TLS &amp; Flow Analysis</h2><span class="sec-meta num">{len(pcap)} finding(s)</span></div>'
            '<div class="table-wrap"><table class="ledger"><thead><tr>'
            "<th>Detector</th><th>Target / Flow</th><th>Fingerprint / Telemetry</th><th>Notes</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )

    # Auditd Provenance
    audit = findings.get("audit") or []
    if audit:
        rows = []
        for af in audit:
            rows.append(
                f'<tr data-plane="audit">'
                f'<td><span class="flag sev-high">{_esc(af.get("detector", ""))}</span></td>'
                f'<td class="mono num">{_esc(af.get("pid", "—"))}</td>'
                f'<td class="code-cell">{_esc(af.get("exe", "—"))}</td>'
                f'<td class="code-cell">{_esc(af.get("peer") or af.get("argv0") or ", ".join(af.get("markers") or []) or "—")}</td>'
                f'<td class="note-cell">{_esc(af.get("note", ""))}</td>'
                f"</tr>"
            )
        sections_html.append(
            '<section id="sec-audit" class="report-sec">'
            f'<div class="sec-header"><h2>Auditd Provenance &amp; LotL Analysis</h2><span class="sec-meta num">{len(audit)} finding(s)</span></div>'
            '<div class="table-wrap"><table class="ledger"><thead><tr>'
            "<th>Detector</th><th>PID</th><th>Executable</th><th>Detail</th><th>Notes</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )

    # eBPF Runtime Telemetry
    ebpf = findings.get("ebpf") or []
    if ebpf:
        rows = []
        for ef in ebpf:
            sev = f'sev-{ef.get("severity", "high")}'
            detail = (
                ef.get("peer")
                or ", ".join(ef.get("peers") or [])
                or ", ".join(str(x) for x in (ef.get("new_names") or []))
                or (f"count={ef['count']}" if ef.get("count") is not None else "—")
            )
            rows.append(
                f'<tr data-plane="ebpf">'
                f'<td><span class="flag {_esc(sev)}">{_esc(ef.get("detector", ""))}</span></td>'
                f'<td class="mono num">{_esc(ef.get("pid", "—"))}</td>'
                f'<td class="code-cell">{_esc(", ".join(ef.get("comms") or []) or "—")}</td>'
                f'<td class="code-cell">{_esc(detail)}</td>'
                f'<td class="note-cell">{_esc(ef.get("note", ""))}</td>'
                f"</tr>"
            )
        sections_html.append(
            '<section id="sec-ebpf" class="report-sec">'
            f'<div class="sec-header"><h2>eBPF Runtime Telemetry Correlation</h2><span class="sec-meta num">{len(ebpf)} finding(s)</span></div>'
            '<div class="table-wrap"><table class="ledger"><thead><tr>'
            "<th>Detector</th><th>PID</th><th>Comms</th><th>Detail</th><th>Notes</th>"
            f'</tr></thead><tbody>{"".join(rows)}</tbody></table></div></section>'
        )

    # Caveats
    caveat_lis = "".join(f"<li>{_esc(c)}</li>" for c in caveats)
    sections_html.append(
        '<section id="sec-caveats" class="report-sec">'
        '<div class="sec-header"><h2>Operational Caveats</h2><span class="sec-meta">Read-only forensic safety rules</span></div>'
        f'<ul class="caveat-list">{caveat_lis}</ul></section>'
    )

    has_any_findings = bool(signal_rows_data or any(findings.get(k) for k, _ in _PLANE_META))
    tab_btns = ['<button type="button" class="tab-btn" data-filter-plane="all" aria-pressed="true">All Findings</button>']
    for key, label in _PLANE_META:
        if findings.get(key):
            tab_btns.append(
                f'<button type="button" class="tab-btn" data-filter-plane="{key}" aria-pressed="false">{_esc(label)}</button>'
            )
    filter_strip_html = (
        '<div class="filter-strip" role="search">'
        f'<div class="tab-row">{"".join(tab_btns)}</div>'
        '<div class="search-group">'
        '<span id="filter-match-count" class="match-note" aria-live="polite"></span>'
        '<div class="search-box">'
        f'{_SVG_ICONS["search"]}'
        '<input id="evidence-search" class="search-field" type="search" '
        'placeholder="Filter PIDs, paths, hashes, peers..." aria-label="Filter evidence">'
        "</div></div></div>"
        '<div id="filter-empty-state" class="notice-band hidden">'
        '<p>No findings match the current filter. '
        '<button type="button" id="reset-filters" class="micro-act"><span>Reset filters</span></button></p>'
        "</div>"
        if has_any_findings
        else ""
    )

    raw_json_esc = _esc(json.dumps(findings, indent=2))
    raw_json_script = _safe_json_for_script(findings)
    guidance = _VERDICT_GUIDANCE.get(vcode, "")

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GSocket Hunter — {_esc(hostname)} ({_esc(vcode)})</title>
<style>
{_html_document_css()}
</style>
</head>
<body class="state-{_esc(vcode)}">
<div class="signal-stripe" aria-hidden="true"></div>
<div class="page">
  <header class="topbar">
    <div class="brand-mark">
      <span class="brand-name">gsocket-hunter</span>
      <span class="brand-ver">v{_esc(VERSION)}</span>
    </div>
    <div class="util-strip">
      <button type="button" class="util-btn" id="copy-json-btn">{_SVG_ICONS["copy"]}<span>Copy JSON</span></button>
      <button type="button" class="util-btn" id="print-report">{_SVG_ICONS["print"]}<span>Print</span></button>
      <button type="button" class="util-btn" id="theme-toggle" aria-pressed="false">{_SVG_ICONS["theme"]}<span>Night</span></button>
    </div>
  </header>

  <section class="dossier-head" aria-label="Scan verdict and score">
    <div class="verdict-col">
      <div class="verdict-title-row" role="status">
        <span class="state-block" aria-hidden="true"></span>
        <h1>{_esc(verdict)}</h1>
      </div>
      <p class="verdict-lead">{_esc(guidance)}</p>
      <dl class="specimen-grid">
        <div class="spec-cell"><dt>Host</dt><dd>{_esc(hostname)}</dd></div>
        <div class="spec-cell"><dt>Mode</dt><dd>{_esc(mode)}</dd></div>
        <div class="spec-cell"><dt>Scanned UTC</dt><dd>{_esc(scanned_at)}</dd></div>
        <div class="spec-cell"><dt>Signals</dt><dd>{len(signal_rows_data)} triggered</dd></div>
      </dl>
    </div>

    <div class="score-col">
      <div class="score-top">
        <span class="score-figure">{score}</span>
        <span class="score-denom">composite score<br>/ 80 probable threshold</span>
      </div>
      <div class="vernier" aria-label="Score threshold scale">
        <div class="vernier-needle" style="left:{fill_pct:.2f}%"></div>
        <div class="vernier-rail"><div class="vernier-fill" style="width:{fill_pct:.2f}%"></div></div>
        <div class="vernier-marks">
          <span class="vernier-mark at-zero">0</span>
          <span class="vernier-mark" style="left:{t15:.2f}%">15<span class="mark-lbl"> Weak</span></span>
          <span class="vernier-mark" style="left:{t50:.2f}%">50<span class="mark-lbl"> Inv</span></span>
          <span class="vernier-mark" style="left:{t80:.2f}%">80<span class="mark-lbl"> Prob</span></span>
          <span class="vernier-mark at-end">{ruler_max}</span>
        </div>
      </div>
    </div>
  </section>

  <nav class="plane-matrix" aria-label="Detection plane summary">
    {"".join(matrix_cells)}
  </nav>

  <main>
    {filter_strip_html}
    {"".join(sections_html)}

    <details class="raw-block">
      <summary>
        <span>Raw JSON Evidence Payload</span>
        <span class="toggle-ico">{_SVG_ICONS["plus"]}</span>
      </summary>
      <pre class="json-pre"><code>{raw_json_esc}</code></pre>
    </details>
  </main>

  <footer class="colophon">
    <span>gsocket-hunter v{_esc(VERSION)} · Offline standalone dossier (zero external network assets)</span>
    <span>Safety rule enforced: GS_* environment variable values are never read or serialized.</span>
  </footer>
</div>

<script id="raw-findings-json" type="application/json">{raw_json_script}</script>
<script>
{_html_document_js()}
</script>
</body>
</html>
"""


def render_remote_html_report(results: list[dict[str, Any]], targets: list[str]) -> str:
    """Render a standalone HTML dossier for remote HTTP key-file probing."""
    fake_findings: dict[str, Any] = {
        "version": VERSION,
        "scanned_at": utc_now_iso(),
        "hostname": f"{len(targets)} remote target(s)",
        "mode": "remote-http-probe",
        "score": 80 if results else 0,
        "verdict": "PROBABLE UNAUTHORIZED GSOCKET BACKDOOR" if results else "NO SIGNIFICANT FINDINGS",
        "score_breakdown": {
            "files": 0,
            "persistence": 0,
            "processes": 0,
            "network": 80 if results else 0,
            "pcap": 0,
            "audit": 0,
            "ebpf": 0,
        },
        "files": [],
        "persistence": [],
        "processes": [],
        "network": [
            {
                "peer": r["url"],
                "category": r.get("kind", "exposed_key_file"),
                "pid": "—",
                "exe": f"HTTP {r['status']} ({r['size']}B, sha256:{r['sha256'][:12]})",
                "note": r["note"],
            }
            for r in results
        ],
        "pcap": [],
        "audit": [],
        "ebpf": [],
        "reasons": [f"remote exposure: {r['url']} ({r.get('kind', 'key file')}, {r['size']} bytes)" for r in results],
        "signals": [
            {"plane": "network", "points": 80, "reason": f"remote exposure: {r['url']} ({r.get('kind', 'key file')}, {r['size']} bytes)"}
            for r in results
        ],
        "caveats": [
            "Remote probe uses HTTP/HTTPS GET requests only; never validate recovered secrets against GSRN.",
            "Treat any confirmed key file as a live bearer credential and rotate/remediate the target host.",
        ],
    }
    return render_html_report(fake_findings)


# ── Orchestration & default report output ──────────────────

def resolve_report_prefix(out_arg: str) -> Path:
    """Resolve --out into a file prefix (directories default to <dir>/gsocket-report)."""
    raw = out_arg.strip()
    p = Path(raw)
    if raw.endswith(("/", "\\")) or p.is_dir():
        return p / "gsocket-report"
    if p.suffix.lower() in (".json", ".md", ".html"):
        return p.with_suffix("")
    return p


def write_all_reports(prefix: Path, json_text: str, md_text: str, html_text: str) -> tuple[Path, Path, Path]:
    prefix.parent.mkdir(parents=True, exist_ok=True)
    json_p = Path(str(prefix) + ".json")
    md_p = Path(str(prefix) + ".md")
    html_p = Path(str(prefix) + ".html")
    json_p.write_text(json_text, encoding="utf-8")
    md_p.write_text(md_text, encoding="utf-8")
    html_p.write_text(html_text, encoding="utf-8")
    return json_p, md_p, html_p


def collect_homes(root: Path, live_linux: bool) -> list[Path]:
    raw: list[Path] = []
    root_home = root_join(root, "/root")
    if _safe_is_dir(root_home):
        raw.append(root_home)
    home_parent = root_join(root, "/home")
    if _safe_is_dir(home_parent):
        raw.extend(c for c in _safe_iterdir(home_parent) if _safe_is_dir(c))
    if live_linux:
        cur = Path(os.path.expanduser("~"))
        if _safe_is_dir(cur):
            raw.append(cur)

    # Deduplicate by resolved path so /root or current user's $HOME is never double-scored
    deduped: list[Path] = []
    seen: set[str] = set()
    for p in raw:
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key not in seen:
            seen.add(key)
            deduped.append(p)
    return deduped


def local_scan(
    root: Path,
    proc_override: Path | None = None,
    pcap_path: Path | None = None,
    audit_log_path: Path | None = None,
    ebpf_log_path: Path | None = None,
    resolve_dns: bool = True,
    deep_procs: bool = False,
    relay_ips_override: set[str] | None = None,
) -> dict[str, Any]:
    live_linux = is_live_linux(root)
    is_offline = root != Path("/")
    caveats = [
        "A YARA hit or string hit proves tool identity, not intent - authorized admins may legitimately use GSocket.",
        "A dormant implant may show no live network connection; absence of connections is not proof of cleanliness.",
        "Never validate a recovered secret against GSRN; it can alert the operator and constitutes unauthorized access.",
    ]

    if not live_linux and not is_offline and not any([proc_override, pcap_path, audit_log_path, ebpf_log_path]):
        caveats.append(
            "Non-Linux host detected without --root/--pcap/--audit-log/--ebpf-log: live Linux /proc and socket checks were skipped."
        )
    if live_linux and hasattr(os, "geteuid") and os.geteuid() != 0:
        caveats.append(
            "Running as non-root user: restricted paths (/var/spool/cron/crontabs, /root, other users' /proc entries) were skipped. Re-run with sudo for full coverage."
        )

    homes = collect_homes(root, live_linux) if (live_linux or is_offline) else []
    files = scan_file_artifacts(root, homes) if (live_linux or is_offline) else []
    persistence, ref_bins = scan_persistence(root, homes) if (live_linux or is_offline) else ([], [])

    # Also inspect binaries explicitly referenced by persistence entries (survives arbitrary renaming)
    existing_paths = {f["path"] for f in files}
    for ref in ref_bins:
        rp = root_join(root, ref)
        disp = posix_display_path(rp, root)
        if rp.is_file() and disp not in existing_paths:
            if read_bytes(rp, 4) == b"\x7fELF":
                files.append(file_finding(rp, "ELF binary referenced by persistence entry", root=root))
                existing_paths.add(disp)

    files = scan_binary_markers(files)

    # Resolve procfs source (live /proc, explicit --proc, or offline <root>/proc snapshot)
    proc_dir: Path | None = None
    if proc_override and proc_override.is_dir():
        proc_dir = proc_override
    elif live_linux:
        proc_dir = Path("/proc")
    elif is_offline and root_join(root, "/proc").is_dir():
        proc_dir = root_join(root, "/proc")

    tcp_conns: list[dict[str, Any]] | None = None
    if proc_dir is not None:
        tcp_conns = parse_proc_net_tcp(proc_dir)

    processes, inode_to_proc = scan_processes(proc_dir, root=root, tcp_conns=tcp_conns, deep_procs=deep_procs)

    is_root_user = bool(live_linux and hasattr(os, "geteuid") and os.geteuid() == 0)
    should_scan_net = proc_dir is not None or live_linux
    relay_ips_for_logs: set[str] = set(relay_ips_override or ())
    if should_scan_net:
        if relay_ips_override is None and resolve_dns:
            relay_ips_for_logs, _ = resolve_relay_ips()
        network = scan_network(
            tcp_conns=tcp_conns if proc_dir is not None else None,
            inode_to_proc=inode_to_proc,
            resolve_dns=resolve_dns,
            is_root_user=is_root_user,
            relay_ips_override=relay_ips_for_logs if (relay_ips_override is not None or resolve_dns) else None,
        )
    else:
        network = []

    pcap_findings = scan_pcap(pcap_path) if pcap_path else []

    audit_paths: list[Path] = []
    if audit_log_path:
        audit_paths.append(audit_log_path)
    elif is_offline or live_linux:
        default_audit = root_join(root, "/var/log/audit/audit.log")
        if default_audit.is_file():
            audit_paths.append(default_audit)
    audit_findings = scan_audit_logs(audit_paths, relay_ips=relay_ips_for_logs) if audit_paths else []

    ebpf_findings = scan_ebpf_events(ebpf_log_path, relay_ips=relay_ips_for_logs) if ebpf_log_path else []

    # Strip internal fs_path before returning/serializing findings
    public_files = [{k: v for k, v in f.items() if k != "fs_path"} for f in files]

    mode_label = (
        "live-host"
        if live_linux
        else f"offline-tree({root})"
        if is_offline
        else "artifact-analysis"
        if any([proc_override, pcap_path, audit_log_path, ebpf_log_path])
        else "local-non-linux"
    )

    hostname = socket.gethostname() if (live_linux or not is_offline) else (root.resolve().name or "offline-host")
    findings: dict[str, Any] = {
        "version": VERSION,
        "scanned_at": utc_now_iso(),
        "hostname": hostname,
        "mode": mode_label,
        "files": public_files,
        "persistence": persistence,
        "processes": processes,
        "network": network,
        "pcap": pcap_findings,
        "audit": audit_findings,
        "ebpf": ebpf_findings,
    }
    score, verdict, reasons, breakdown, signals = score_host_detailed(findings)
    findings["score"] = score
    findings["verdict"] = verdict
    findings["reasons"] = reasons
    findings["signals"] = signals
    findings["score_breakdown"] = breakdown
    findings["caveats"] = caveats
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Detect GSocket (gs-netcat) backdoor persistence and C2 activity. Writes .json, .md, and .html reports by default."
    )
    ap.add_argument("--root", type=Path, default=Path("/"), help="scan an offline/evidence tree instead of the live host")
    ap.add_argument("--proc", type=Path, help="override procfs directory (for offline /proc snapshots)")
    ap.add_argument("--pcap", type=Path, help="analyze a .pcap/.pcapng for GSRN DNS, TLS-SRP, TLS-in-TLS, and C2 flow patterns")
    ap.add_argument("--audit-log", type=Path, help="analyze a Linux auditd log for memfd/prctl/masquerade/LotL provenance")
    ap.add_argument("--ebpf-log", type=Path, help="ingest JSONL runtime telemetry from bpftrace probes")
    ap.add_argument("--emit-ebpf", action="store_true", help="print ready-to-run bpftrace probes to stdout and exit")
    ap.add_argument("--no-dns", action="store_true", help="skip live DNS resolution of GSRN relay domains (offline/air-gapped)")
    ap.add_argument("--deep-procs", action="store_true", help="scan all readable /proc/<pid>/exe binaries for GSocket markers")
    ap.add_argument("--url", help="probe a single URL for web-exposed GSocket key files")
    ap.add_argument("--remote", type=Path, help="file with one base URL per line to probe")
    ap.add_argument("--report", metavar="URL", help="submit scan results to a gsocket-hunter-cloud instance")
    ap.add_argument("--api-key", default=os.environ.get("GSH_API_KEY"), help="API key for --report (or set GSH_API_KEY)")
    ap.add_argument(
        "--out",
        default="reports/gsocket-report",
        help="output path prefix or directory for generated .json, .md, and .html reports (default: reports/gsocket-report)",
    )
    ap.add_argument("--no-reports", action="store_true", help="print summary to stdout without writing report files")
    args = ap.parse_args(argv)

    if args.emit_ebpf:
        print(BPFTRACE_TEMPLATE)
        return 0

    report_prefix = resolve_report_prefix(args.out)

    if args.url or args.remote:
        targets: list[str] = []
        if args.url:
            targets.append(args.url)
        if args.remote:
            if not args.remote.is_file():
                print(f"error: remote target file not found: {args.remote}", file=sys.stderr)
                return 4
            targets += [
                l.strip()
                for l in args.remote.read_text(encoding="utf-8", errors="replace").splitlines()
                if l.strip() and not l.strip().startswith("#")
            ]
        results = scan_remote(targets)
        print(f"Scanned {len(targets)} target(s), {len(results)} confirmed exposure(s):")
        for r in results:
            print(f"  [EXPOSED] {r['url']} ({r['size']} bytes, {r['kind']}, sha256 {r['sha256'][:16]}...)")
            print(f"            {r['note']}")
        if not args.no_reports:
            jp, mp, hp = write_all_reports(
                report_prefix,
                json.dumps(results, indent=2),
                render_remote_markdown_report(results, targets),
                render_remote_html_report(results, targets),
            )
            print(f"Reports written: {jp}, {mp}, {hp}")
        return 3 if results else 0

    findings = local_scan(
        args.root,
        proc_override=args.proc,
        pcap_path=args.pcap,
        audit_log_path=args.audit_log,
        ebpf_log_path=args.ebpf_log,
        resolve_dns=not args.no_dns,
        deep_procs=args.deep_procs,
    )
    print(f"gsocket-hunter v{VERSION} | mode: {findings['mode']}")
    print(f"Score: {findings['score']}  ->  {findings['verdict']}")
    if findings["reasons"]:
        print("Signals:")
        for r in findings["reasons"]:
            print(f"  [+] {r}")
    for section in ["files", "persistence", "processes", "network", "pcap", "audit", "ebpf"]:
        if findings[section]:
            print(f"{section.capitalize()}: {len(findings[section])} finding(s)")
    for c in findings["caveats"]:
        print(f"  ! {c}")

    if not args.no_reports:
        jp, mp, hp = write_all_reports(
            report_prefix,
            json.dumps(findings, indent=2),
            render_markdown_report(findings),
            render_html_report(findings),
        )
        print(f"Reports written: {jp}, {mp}, {hp}")

    scan_exit = 0
    if findings["score"] >= 80:
        scan_exit = 2
    elif findings["score"] >= 50:
        scan_exit = 1

    if args.report:
        if not args.api_key:
            print("error: --api-key or GSH_API_KEY is required with --report", file=sys.stderr)
            return 4
        payload = build_report_payload(findings, args.root)
        result = submit_report(payload, args.report, args.api_key)
        if result.get("fatal") or result.get("status") not in (200, 202):
            print(f"report submission failed: {result.get('error') or result.get('status')}", file=sys.stderr)
            return 4
        print(f"report submitted: {payload['clientReportId']} -> HTTP {result['status']}")

    return scan_exit


if __name__ == "__main__":
    sys.exit(main())
