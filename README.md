# gsocket-hunter

Agentless scanner and forensic analyzer that detects [GSocket](https://gsocket.io) (`gs-netcat`) backdoor persistence, disguised processes, and encrypted relay activity on Linux hosts — zero third-party dependencies, stdlib-only Python 3.

Threat actors weaponize GSocket's relay-based encrypted reverse shell (`gs-netcat` over the Global Socket Relay Network) as a stealthy C2 backdoor on compromised Linux servers (see [Microsoft's 2026 analysis](https://www.microsoft.com/en-us/security/blog/2026/11/11/global-socket-how-threat-actors-weaponizing-gsocket-stealthy-c2/)). Because traffic flows outbound through public or private relays over ports `443`/`7350` with end-to-end TLS-SRP encryption, reliable detection combines host-level ground truth, ELF structural analysis, kernel/audit provenance, and encrypted network metadata.

## What it detects

| Signal | Source / Mode |
|---|---|
| Hidden `.gs-*` staging dirs (`/dev/shm`, `/tmp`, `/var/tmp`, `/run`), known deployment filenames (`defunct`, `npm-cli`, `systemd-remount-d`, `.gsn_ora`) | File artifacts |
| Disguised home paths (`.config/htop/defunct*`, `.config/dbus/defunct*`, `.ssh/putty`, `.ssh/id_rsa.gs`, non-PEM fake `.ssh/id_rsa`) & web-root key files | File artifacts |
| Renamed, stripped, or UPX/high-entropy packed ELF binaries in staging paths, persistence targets, and live `/proc/<pid>/exe` (GSocket strings + RFC 5054 SRP + PTY/`prctl` capability cluster) | ELF structural & binary analyzer |
| Cron (`/etc/crontab`, `cron.*`, spools), systemd units/timers/drop-ins, shell profiles, `.ssh/rc`, `.config/autostart`, and `/etc/ld.so.preload` (tiered markers to prevent false positives) | Persistence surfaces |
| Bracketed `[kthread]` and non-bracketed daemon `argv[0]`/`comm` vs `/proc/<pid>/exe` masquerading (`exec -a`, `prctl(PR_SET_NAME)`) | Process truth check |
| Fileless `/memfd:` executables and non-system `(deleted)` executables (with low-weight cap for upgraded system package daemons) | Process truth check |
| `GS_*` environment variable **names** (never values), suspicious `LD_PRELOAD` / `gsocket_dso` mappings, and non-terminal processes holding `/dev/ptmx` + outbound `443`/`7350` sockets (or spawning shells) | Process & fd correlation |
| Pure-Python `/proc/net/tcp{,6}` (with `ss` fallback) matching GSRN IPv4/IPv6 pool (`gs.thc.org`, `a.gs.thc.org`–`z.gs.thc.org`, `gsocket.io`, `gsocket.ai`, `gsgg.b-cdn.net`), port `7350`, Tor SOCKS (`9050`/`9150`), suspicious `443` egress, and rootkit orphan sockets | Network check |
| Passive `.pcap`/`.pcapng` analysis: GSRN DNS queries, RFC 5054 TLS-SRP (`0xC01A`–`0xC022` / ext `0x000C`) & JA4-style ClientHello fingerprinting, TLS-in-TLS double-handshake RRP bursts, MAD-calibrated periodic keep-alives, and encrypted interactive shell timing | `--pcap` |
| Linux `auditd` log provenance: `memfd_create`, `prctl(PR_SET_NAME)`, `EXECVE`/`PROCTITLE` masquerading, LotL deployment commands, and outbound `SOCKADDR` connects | `--audit-log` (auto-detected under `--root`) |
| Ready-to-run `bpftrace` kernel & OpenSSL SRP uprobe script + JSONL runtime event correlation (`memfd_create -> execve`, `prctl`, `/dev/ptmx + connect`, `getdents64` timing anomalies) | `--emit-ebpf` / `--ebpf-log` |
| Web-exposed key files or ELF binaries (`/defunct.dat`, `/.config/htop/defunct.dat`, ...) with HTML/JSON/XML catch-all filtering | `--url` / `--remote` |

## Usage

Every scan automatically generates **`.json`**, **`.md`**, and standalone offline **`.html`** reports under `reports/gsocket-report.{json,md,html}` by default (override path/prefix with `--out`, or pass `--no-reports` for stdout-only).

```bash
# Scan the local Linux host and write reports/gsocket-report.{json,md,html}
sudo python3 gsocket-hunter.py

# Write reports under a custom prefix or directory
sudo python3 gsocket-hunter.py --out reports/prod-web-01

# Scan all readable /proc/<pid>/exe binaries (deeper renamed-binary scan) or run air-gapped
sudo python3 gsocket-hunter.py --deep-procs --no-dns

# Scan a mounted forensic / offline evidence tree (including optional <root>/proc and audit.log)
python3 gsocket-hunter.py --root /mnt/evidence --no-dns --out reports/evidence

# Passive PCAP / TLS-in-TLS & encrypted flow analysis
python3 gsocket-hunter.py --pcap capture.pcap --out reports/pcap-analysis

# Auditd provenance & LotL reverse-shell log analysis
python3 gsocket-hunter.py --audit-log /var/log/audit/audit.log

# Generate eBPF (bpftrace) runtime probes, then correlate captured JSONL telemetry
python3 gsocket-hunter.py --emit-ebpf > gsocket-probes.bt
sudo bpftrace gsocket-probes.bt > ebpf-events.jsonl
python3 gsocket-hunter.py --ebpf-log ebpf-events.jsonl

# Probe your own web servers for web-accessible key files (HTTP/HTTPS GET-only)
python3 gsocket-hunter.py --url https://your-server.example.com
python3 gsocket-hunter.py --remote urls.txt   # one base URL per line

# Submit metadata-only scan report to a gsocket-hunter-cloud endpoint
sudo python3 gsocket-hunter.py --report https://cloud.example --api-key gh_live_...
```

## Scoring and exit codes

Findings are combined into a weighted score:

- **80+** — `PROBABLE UNAUTHORIZED GSOCKET BACKDOOR` → exit `2`
- **50–79** — `INVESTIGATE - multiple correlated signals` → exit `1`
- **15–49** — `WEAK SIGNALS - review manually` → exit `0`
- **<15** — `NO SIGNIFICANT FINDINGS` → exit `0`
- Remote confirmed exposure (`--url` / `--remote`) → exit `3`
- Report submission or input error (`--report` / unreadable `--remote`) → exit `4`

Exit codes make it cron-friendly: schedule it with a systemd timer and alert on non-zero.

## Research foundations (arXiv)

Detection modules in `v2.0.0` operationalize techniques from the following security research preprints:

- **TLS Fingerprinting & Multi-View Encrypted C2**: *Positional-Unigram Byte Models for Generalized TLS Fingerprinting* ([arXiv:2405.07848](https://arxiv.org/abs/2405.07848)); *Multi-View Fusion for Encrypted C2 Detection* ([arXiv:2609.27311](https://arxiv.org/abs/2609.27311)).
- **Encapsulated / Nested TLS ("TLS-in-TLS") & Sequence Models**: *CenShaper* ([arXiv:2611.31016](https://arxiv.org/abs/2611.31016)); *obfsgen* ([arXiv:2611.15019](https://arxiv.org/abs/2611.15019)); *NetMamba* / *NetMamba+* ([arXiv:2405.11449](https://arxiv.org/abs/2405.11449), [arXiv:2601.21792](https://arxiv.org/abs/2601.21792)).
- **Encrypted C2 Flow Metadata, Beaconing & Interactive Shells**: *Beyond the Handshake (ARTS)* ([arXiv:2612.39344](https://arxiv.org/abs/2612.39344)); *GESR* ([arXiv:2605.07536](https://arxiv.org/abs/2605.07536)); *Striking Back At Cobalt* ([arXiv:2506.08922](https://arxiv.org/abs/2506.08922)); *Tweaking Metasploit to Evade Encrypted C2 Traffic Detection* ([arXiv:2209.00943](https://arxiv.org/abs/2209.00943)); *When Agents Look Like Beacons* ([arXiv:2609.19091](https://arxiv.org/abs/2609.19091)).
- **eBPF Runtime Security, TLS Uprobes & Rootkit Timing**: *Modular Linux Malware Detection Using YARA, eBPF, and Host Telemetry* ([arXiv:2612.23934](https://arxiv.org/abs/2612.23934)); *eBPF-PATROL* ([arXiv:2511.18155](https://arxiv.org/abs/2511.18155)); *AgentSight* ([arXiv:2508.02736](https://arxiv.org/abs/2508.02736)); *Trace of the Times* ([arXiv:2503.02402](https://arxiv.org/abs/2503.02402)); *Kernel-level Rootkit Detection Survey* ([arXiv:2304.00473](https://arxiv.org/abs/2304.00473)).
- **Auditd / Provenance & LotL Reverse Shells**: *Living-off-The-Land Reverse-Shell Detection by Informed Data Augmentation* ([arXiv:2402.18329](https://arxiv.org/abs/2402.18329)); *No Provenance Left Behind* ([arXiv:2510.08479](https://arxiv.org/abs/2510.08479)).
- **Stripped, Packed & Adversarial ELF Analysis**: *jTrans* ([arXiv:2205.12713](https://arxiv.org/abs/2205.12713)); *Packed Malware Detection Using Grayscale Binary-to-Image Representations* ([arXiv:2512.15414](https://arxiv.org/abs/2512.15414)); *Adversarial Malware Generation in Linux ELF Binaries* ([arXiv:2604.22639](https://arxiv.org/abs/2604.22639)).

## Safety rules baked in

- Never reads or prints `GS_*` environment variable **values** (names only).
- Never attempts to use or validate a recovered shared secret against GSRN — that can tip off the operator and constitutes unauthorized access to their channel.
- Read-only: never executes, modifies, or loads anything on the scanned host (`--emit-ebpf` only prints a `bpftrace` template to stdout).
- Remote mode: `http://` and `https://` GET requests only. Point it **only at infrastructure you own or are explicitly authorized to test**.
- Cloud `--report` payloads carry paths, hashes, and metadata only — never file contents or `GS_*` values.
- HTML reports are 100% self-contained (zero external assets) and HTML-escape every untrusted host field against XSS.

## Caveats

- A string/marker hit proves tool **identity, not intent** — authorized admins can legitimately use GSocket. Correlate signals before pulling a host.
- A dormant implant may show no live relay connection; absence of network findings is not proof of cleanliness.
- Periodic encrypted flows can also arise from legitimate long-lived services or MCP/AI agents ([arXiv:2609.19091](https://arxiv.org/abs/2609.19091)); correlate network signals with host telemetry.
- For forensic-grade confirmation, pair this with Elastic's maintained `Multi_Hacktool_Gsocket` YARA rule over acquired evidence.

## Roadmap

- Signed detection-feed manifests (detection-as-code updates)
- Broader Linux backdoor family coverage (BPFDoor, Symbiote, Sliver, Chisel)
- Container network-namespace (`/proc/<pid>/net/tcp{,6}`) socket inspection

## Author

psikoma ([psk@psikoma.dev](mailto:psk@psikoma.dev)) · [github.com/psikoma](https://github.com/psikoma)

## License

MIT — see [LICENSE](LICENSE).
