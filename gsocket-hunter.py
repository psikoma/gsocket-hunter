#!/usr/bin/env python3
"""
gsocket-hunter.py - Detect GSocket (gs-netcat) backdoor persistence on Linux hosts.

Modes:
  Local scan (default)      python3 gsocket-hunter.py
  Offline evidence tree     python3 gsocket-hunter.py --root /mnt/evidence
  Remote key-file probe     python3 gsocket-hunter.py --url https://target
                            python3 gsocket-hunter.py --remote urls.txt
  Report to cloud           python3 gsocket-hunter.py --report https://cloud.example \
                              --api-key gh_live_...   (or GSH_API_KEY env var)

Scoring model adapted from Egnworks' public detection engineering proposal
(50 = investigate, 80 = probable unauthorized GSocket access).

Safety rules baked in:
  - Never reads or prints values of GS_* environment variables (names only).
  - Never attempts to use or validate a recovered shared secret against GSRN.
  - Never executes or modifies anything; read-only evidence collection.
  - Report payloads carry paths, hashes and metadata only — never file contents.

Exit codes: 0 = no significant findings, 1 = investigate, 2 = probable backdoor,
            3 = remote confirmed exposure, 4 = report submission failed.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
import urllib.error
import uuid
from datetime import datetime, timezone
from pathlib import Path

VERSION = "1.1.0"

RELAY_DOMAINS = ["gs.thc.org", "gsocket.io", "gsocket.ai", "gsgg.b-cdn.net"]

# Strings compiled into gs-netcat (subset of Elastic's Multi_Hacktool_Gsocket YARA rule)
BINARY_MARKERS = [
    b"GSOCKET_SECRET", b"GS_HIJACK_PORTS", b"GSOCKET_NO_GREETINGS",
    b"GS-NETCAT(1)", b"gs-netcat", b"GSOCKET_ARGS",
]

# Known deployment filenames observed in real intrusions (Elastic, Sansec, JPCERT/CC, SANS)
KNOWN_FILENAMES = {"defunct", "npm-cli", "gs-netcat", "gsocket", "systemd-remount-d"}

GS_ENV_NAMES = {
    "GS_ARGS", "GS_HOST", "GS_PORT", "GSOCKET_ARGS", "GSOCKET_DOMAIN",
    "GSOCKET_HOST", "GSOCKET_PORT", "GSOCKET_SECRET", "GS_HIDDEN_NAME",
    "GS_TG_TOKEN", "GS_TG_CHATID",
}

BRACKETED = re.compile(r"^\[[^\]]+\]$")

PERSISTENCE_MARKERS = [
    ".gs-", "/dev/shm", "gsocket", "gs-netcat", "GSOCKET", "GS_ARGS",
    "exec -a", "defunct", "npm-cli", "systemd-remount-d",
]

REMOTE_PROBE_PATHS = [
    "defunct.dat", ".config/htop/defunct.dat", ".config/htop/defunct",
    "npm-cli.dat", ".config/dbus/defunct", ".gs-0", ".gs-1000",
    ".ssh/putty", "qfile", ".ssh/id_rsa.gs",
]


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


def file_finding(path: Path, note: str) -> dict:
    try:
        st = path.stat()
        return {
            "path": str(path), "note": note, "size": st.st_size,
            "mode": oct(st.st_mode & 0o777), "sha256": sha256_file(path),
        }
    except OSError:
        return {"path": str(path), "note": note, "error": "stat failed"}


# ── File artifacts ─────────────────────────────────────────

def scan_file_artifacts(root: Path, homes: list[Path]) -> list[dict]:
    findings = []

    known_paths = [
        "/usr/bin/defunct", "/usr/bin/systemd-remount-d",
        "/tmp/systemd-remount-d", "/tmp/.gsn_ora",
    ]
    for rel in known_paths:
        p = root / rel.lstrip("/")
        if p.exists():
            findings.append(file_finding(p, "known GSocket deployment filename"))

    globs = ["/dev/shm/.gs-*", "/tmp/.gs-*", "/run/.gs-*", "/var/tmp/.gs-*"]
    for pattern in globs:
        for p in root.glob(pattern.lstrip("/")):
            if p.is_file():
                findings.append(file_finding(p, "hidden .gs-* staging path"))
            elif p.is_dir():
                for child in p.rglob("*"):
                    if child.is_file():
                        findings.append(file_finding(child, f"inside hidden staging dir {p.name}"))

    # Web roots: staged key files under web-accessible trees
    for webroot_rel, marker in [("/var/www", "web root"), ("/srv", "srv")]:
        webroot = root / webroot_rel.lstrip("/")
        if webroot.is_dir():
            for name in ["defunct.dat", "npm-cli.dat", "qfile"]:
                for p in webroot.rglob(name):
                    findings.append(file_finding(p, f"key file inside {marker}"))

    # User-home disguises
    for home in homes:
        for rel in [".config/htop/defunct", ".config/htop/defunct.dat",
                    ".config/dbus/defunct", ".config/dbus/defunct.dat",
                    ".ssh/putty", ".ssh/id_rsa"]:
            p = home / rel
            if p.is_file():
                data = read_bytes(p, 4096)
                if rel == ".ssh/id_rsa" and not data.startswith(b"-----BEGIN"):
                    findings.append(file_finding(p, "fake SSH key: not PEM text (possible disguised binary/secret)"))
                else:
                    findings.append(file_finding(p, "known disguised GSocket artifact path"))

    return findings


def scan_binary_markers(findings: list[dict]) -> list[dict]:
    for f in findings:
        p = Path(f["path"])
        data = read_bytes(p, 8 << 20)
        if not data:
            continue
        f["is_elf"] = data[:4] == b"\x7fELF"
        hits = [m.decode() for m in BINARY_MARKERS if m in data]
        if hits:
            f["gsocket_strings"] = hits
    return findings


# ── Persistence surfaces ───────────────────────────────────

def scan_persistence(root: Path, homes: list[Path]) -> list[dict]:
    hits = []

    targets = [
        "/etc/crontab", "/etc/rc.local", "/etc/anacrontab",
    ]
    targets += [str(p) for p in (root / "etc/cron.d").glob("*") if p.is_file()]
    for spool in ["/var/spool/cron/crontabs", "/var/spool/cron"]:
        d = root / spool.lstrip("/")
        if d.is_dir():
            targets += [str(p) for p in d.iterdir() if p.is_file()]

    unit_dirs = ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"]
    unit_files = []
    for ud in unit_dirs:
        d = root / ud.lstrip("/")
        if d.is_dir():
            unit_files += [p for p in d.rglob("*") if p.is_file() and p.suffix == ".service"]

    for home in homes:
        for rel in [".profile", ".bashrc", ".zshrc", ".bash_profile"]:
            p = home / rel
            if p.is_file():
                targets.append(str(p))
        udir = home / ".config/systemd/user"
        if udir.is_dir():
            unit_files += [p for p in udir.rglob("*.service")]

    def has_markers(text: str) -> list[str]:
        return [m for m in PERSISTENCE_MARKERS if m in text]

    for t in targets:
        p = Path(t)
        markers = has_markers(read_text(p))
        if len(markers) >= 1 and t not in ("/etc/rc.local",) or (t == "/etc/rc.local" and len(markers) >= 1):
            if markers:
                hits.append({
                    "surface": "cron/profile/rc",
                    "path": t,
                    "markers": markers,
                })

    for p in unit_files:
        name_hit = p.stem in KNOWN_FILENAMES or p.stem == "defunct"
        markers = has_markers(read_text(p))
        if name_hit or len(markers) >= 2:
            hits.append({
                "surface": "systemd",
                "path": str(p),
                "markers": (["unit name: " + p.name] if name_hit else []) + markers,
            })
    return hits


# ── Process truth checks (live host only) ──────────────────

def scan_processes() -> list[dict]:
    findings = []
    proc = Path("/proc")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            cmdline = read_bytes(entry / "cmdline").split(b"\0")
            cmdline = [c.decode("utf-8", "replace") for c in cmdline if c]
            if not cmdline:
                continue
            try:
                exe = os.readlink(entry / "exe")
            except OSError:
                exe = ""
            environ = read_bytes(entry / "environ").split(b"\0")
            env_names = sorted({e.decode("utf-8", "replace").partition("=")[0] for e in environ if e} & GS_ENV_NAMES)
            bracketed = bool(BRACKETED.fullmatch(cmdline[0])) and exe != ""
            deleted = "(deleted)" in exe or exe.startswith("/memfd:")
            if not (bracketed or deleted or env_names):
                continue
            findings.append({
                "pid": int(entry.name), "argv0": cmdline[0], "exe": exe,
                "kernel_style_argv0": bracketed, "deleted_or_memfd": deleted,
                "gs_env_names": env_names,
                "note": "cmdline can lie; exe link is ground truth. Bracketed argv0 with a userspace exe = exec -a masquerade.",
            })
        except (OSError, ValueError):
            continue
    return findings


# ── Relay connections (live host only) ─────────────────────

def scan_network() -> list[dict]:
    findings = []
    relay_ips = set()
    for domain in RELAY_DOMAINS:
        try:
            for res in socket.getaddrinfo(domain, None, socket.AF_INET):
                relay_ips.add(res[4][0])
        except OSError:
            continue
    if not relay_ips:
        return findings
    try:
        out = subprocess.run(["ss", "-H", "-tn"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return findings
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 5 or cols[0] != "ESTAB":
            continue
        peer = cols[4].rsplit(":", 1)[0]
        if peer in relay_ips:
            findings.append({"peer": peer, "state": "ESTAB",
                             "note": "established connection to GSRN relay infrastructure"})
    return findings


# ── Scoring / verdict ──────────────────────────────────────

def score_host(findings: dict) -> tuple[int, str, list[str]]:
    score = 0
    reasons = []
    has_persistence_ref = bool(findings["persistence"])
    has_secret_file = any(f["path"].endswith(".dat") or ".ssh" in f["path"] for f in findings["files"])
    has_hidden_binary = any(".gs-" in f["path"] or f.get("is_elf") for f in findings["files"])

    for f in findings["files"]:
        if f.get("gsocket_strings"):
            score += 40
            reasons.append(f"gsocket strings in binary: {f['path']} ({', '.join(f['gsocket_strings'])})")
        if f.get("is_elf") and Path(f["path"]).name in KNOWN_FILENAMES:
            score += 10
            reasons.append(f"known deployment filename: {f['path']}")
    for f in findings["files"]:
        if ".gs-" in f["path"]:
            score += 10
            reasons.append(f"hidden staging path: {f['path']}")
    for p in findings["processes"]:
        if p["kernel_style_argv0"]:
            score += 35
            reasons.append(f"pid {p['pid']}: bracketed argv0 '{p['argv0']}' but userspace exe {p['exe']}")
        if p["deleted_or_memfd"]:
            score += 25
            reasons.append(f"pid {p['pid']}: executable deleted or memfd-backed ({p['exe']})")
        if p["gs_env_names"]:
            score += 25
            reasons.append(f"pid {p['pid']}: GSocket env var names present {p['gs_env_names']}")
    if findings["network"]:
        score += 30 * len(findings["network"])
        for n in findings["network"]:
            reasons.append(f"established connection to relay {n['peer']}")
    if has_persistence_ref and has_secret_file:
        score += 30
        reasons.append("persistence surface references both a hidden/disguised binary and a secret file")
    elif has_persistence_ref and has_hidden_binary:
        score += 15
        reasons.append("persistence surface references disguised binary paths")

    if score >= 80:
        verdict = "PROBABLE UNAUTHORIZED GSOCKET BACKDOOR"
    elif score >= 50:
        verdict = "INVESTIGATE - multiple correlated signals"
    elif score >= 15:
        verdict = "WEAK SIGNALS - review manually"
    else:
        verdict = "NO SIGNIFICANT FINDINGS"
    return score, verdict, reasons


# ── Remote HTTP key-file probe ─────────────────────────────

def probe_url(base: str, path: str, timeout: float = 8.0) -> dict | None:
    url = base.rstrip("/") + "/" + path
    req = urllib.request.Request(url, headers={"User-Agent": "gsocket-hunter/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(65536)
            status = resp.status
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
        return None
    except ValueError:
        return None
    if status != 200 or not body:
        return None
    looks_html = body.lstrip()[:1] == b"<"
    if looks_html:
        return None
    return {
        "url": url, "status": status, "size": len(body),
        "note": "non-HTML 200 response - likely exposed GSocket key file. "
                "Treat as a bearer credential: do NOT download beyond this probe, do NOT validate against GSRN.",
        "sha256": hashlib.sha256(body).hexdigest(),
    }


def scan_remote(targets: list[str], threads: int = 10) -> list[dict]:
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(probe_url, base, p): (base, p) for base in targets for p in REMOTE_PROBE_PATHS}
        for fut in concurrent.futures.as_completed(futures):
            r = fut.result()
            if r:
                results.append(r)
    return results


# ── Agent report mode (gsocket-hunter-cloud) ───────────────

def machine_fingerprint(root: Path, hostname: str) -> str:
    """Stable host identity: sha256(machine-id) when available, else sha256(hostname).
    Offline trees fall back to hashing the evidence root path so repeat scans
    of the same tree map to the same host record."""
    for rel in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
        p = root / rel.lstrip("/")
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
    # Z suffix: matches zod's z.string().datetime() (offsets not accepted by default)
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _clean(d: dict) -> dict:
    return {k: v for k, v in d.items() if v is not None}


def build_report_payload(findings: dict, root: Path) -> dict:
    """Map internal scan findings to the @gsh/shared reportPayloadSchema contract.
    Paths, hashes and metadata only — never file contents, never GS_* values."""
    live = root == Path("/")
    hostname = socket.gethostname() if live else (root.resolve().name or "offline-host")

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
            _clean({
                "path": f["path"],
                "note": f.get("note"),
                "sha256": f.get("sha256"),
                "size": f.get("size"),
                "isElf": f.get("is_elf"),
                "gsocketStrings": f.get("gsocket_strings"),
            })
            for f in findings["files"]
        ],
        "persistence": [
            _clean({"surface": p["surface"], "path": p["path"], "markers": p.get("markers")})
            for p in findings["persistence"]
        ],
        "processes": [
            _clean({
                "pid": p["pid"],
                "argv0": p["argv0"],
                "exe": p["exe"],
                "kernelStyleArgv0": p.get("kernel_style_argv0"),
                "deletedOrMemfd": p.get("deleted_or_memfd"),
                "gsEnvNames": p.get("gs_env_names"),
            })
            for p in findings["processes"]
        ],
        "network": [
            _clean({"peer": n["peer"], "note": n.get("note")})
            for n in findings["network"]
        ],
        "reasons": findings["reasons"],
    }


def submit_report(payload: dict, endpoint: str, api_key: str, max_attempts: int = 3) -> dict:
    """POST the report. Retries reuse the SAME clientReportId so the server's
    idempotency table absorbs duplicate submissions. 4xx (except 408/429) is
    a contract failure — fatal, no retry."""
    url = endpoint.rstrip("/") + "/v1/reports"
    body = json.dumps(payload).encode()
    last_err = None
    for attempt in range(max_attempts):
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "content-type": "application/json",
            "x-api-key": api_key,
        })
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
        time.sleep(2 ** attempt)
    return {"status": 0, "error": last_err, "fatal": False}


# ── Orchestration ──────────────────────────────────────────

def local_scan(root: Path) -> dict:
    live = root == Path("/")
    homes = []
    for h in ["/root", "/home"] + ([os.path.expanduser("~")] if live else []):
        hp = root / h.lstrip("/")
        if hp.is_dir():
            if hp.name == "home":
                homes += [c for c in hp.iterdir() if c.is_dir()]
            else:
                homes.append(hp)

    files = scan_file_artifacts(root, homes)
    files = scan_binary_markers(files)
    persistence = scan_persistence(root, homes)
    findings = {
        "mode": "live-host" if live else f"offline-tree({root})",
        "files": files,
        "persistence": persistence,
        "processes": scan_processes() if live else [],
        "network": scan_network() if live else [],
    }
    score, verdict, reasons = score_host(findings)
    findings["score"] = score
    findings["verdict"] = verdict
    findings["reasons"] = reasons
    findings["caveats"] = [
        "A YARA hit or string hit proves tool identity, not intent - authorized admins may legitimately use GSocket.",
        "A dormant implant may show no live network connection; absence of connections is not proof of cleanliness.",
        "Never validate a recovered secret against GSRN; it can alert the operator and constitutes unauthorized access.",
    ]
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Detect GSocket (gs-netcat) backdoor persistence.")
    ap.add_argument("--root", type=Path, default=Path("/"), help="scan an offline/evidence tree instead of the live host")
    ap.add_argument("--url", help="probe a single URL for web-exposed GSocket key files")
    ap.add_argument("--remote", type=Path, help="file with one base URL per line to probe")
    ap.add_argument("--report", metavar="URL", help="submit scan results to a gsocket-hunter-cloud instance (e.g. https://cloud.example)")
    ap.add_argument("--api-key", default=os.environ.get("GSH_API_KEY"), help="API key for --report (or set GSH_API_KEY)")
    ap.add_argument("--json", type=Path, help="write full findings as JSON")
    args = ap.parse_args()

    if args.url or args.remote:
        targets = []
        if args.url:
            targets.append(args.url)
        if args.remote:
            targets += [l.strip() for l in args.remote.read_text().splitlines() if l.strip() and not l.startswith("#")]
        results = scan_remote(targets)
        print(f"Scanned {len(targets)} target(s), {len(results)} confirmed exposure(s):")
        for r in results:
            print(f"  [EXPOSED] {r['url']} ({r['size']} bytes, sha256 {r['sha256'][:16]}...)")
            print(f"            {r['note']}")
        if args.json:
            args.json.write_text(json.dumps(results, indent=2))
        return 3 if results else 0

    findings = local_scan(args.root)
    print(f"gsocket-hunter v{VERSION} | mode: {findings['mode']}")
    print(f"Score: {findings['score']}  ->  {findings['verdict']}")
    if findings["reasons"]:
        print("Signals:")
        for r in findings["reasons"]:
            print(f"  [+] {r}")
    for section in ["files", "persistence", "processes", "network"]:
        if findings[section]:
            print(f"{section.capitalize()}: {len(findings[section])} finding(s)")
    for c in findings["caveats"]:
        print(f"  ! {c}")
    if args.json:
        args.json.write_text(json.dumps(findings, indent=2))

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
