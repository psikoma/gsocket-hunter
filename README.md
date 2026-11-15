# gsocket-hunter

Agentless scanner that detects [GSocket](https://gsocket.io) (gs-netcat) backdoor persistence on Linux hosts — no agents, no daemons, stdlib-only Python 3.

Threat actors have been deploying GSocket's relay-based encrypted reverse shell as a stealthy C2 backdoor on compromised Linux servers (see [Microsoft's 2026 analysis](https://www.microsoft.com/en-us/security/blog/2026/11/11/global-socket-how-threat-actors-weaponizing-gsocket-stealthy-c2/)). Because the implant connects outbound through the shared Global Socket Relay Network, there is no attacker infrastructure to block — detection has to happen on the host, at the seams attackers can't easily fake.

## What it detects

| Signal | Source |
|---|---|
| Hidden `.gs-*` staging dirs (`/dev/shm`, `/tmp`, `/var/tmp`, `/run`) | File artifacts |
| Known deployment names: `defunct`, `npm-cli`, `systemd-remount-d`, `.gsn_ora` | File artifacts |
| Disguised home paths: `.config/htop/defunct.dat`, `.ssh/putty`, fake `id_rsa` | File artifacts |
| Key files staged under web roots (`defunct.dat`, `npm-cli.dat`, `qfile`) | File artifacts |
| Compiled GSocket strings in binaries (`GSOCKET_SECRET`, `GS-NETCAT(1)`, ...) — survives renaming | Binary markers (Elastic YARA subset) |
| Cron / systemd / shell-profile persistence referencing disguised paths or `exec -a` | Persistence surfaces |
| Bracketed `[kthread]`-style argv0 while `/proc/<pid>/exe` points to a real userspace binary | Process truth check |
| `(deleted)` or memfd-backed executables | Process truth check |
| `GS_*` environment variable **names** (never values) | Process truth check |
| Established TCP connections to GSRN relays (`gs.thc.org`, `gsocket.io`, `gsgg.b-cdn.net`) | Network check |
| Web-exposed key files (`/defunct.dat`, `/.config/htop/defunct.dat`, ...) | Remote HTTP probe |

## Usage

```bash
# Scan the local host (run as root to read all /proc entries)
sudo python3 gsocket-hunter.py
sudo python3 gsocket-hunter.py --json findings.json

# Scan a mounted evidence / offline tree
python3 gsocket-hunter.py --root /mnt/evidence

# Probe your own web servers for web-accessible key files (GET-only)
python3 gsocket-hunter.py --url https://your-server.example.com
python3 gsocket-hunter.py --remote urls.txt   # one base URL per line
```

## Scoring and exit codes

Findings are combined into a weighted score (adapted from public detection-engineering proposals):

- **80+** — `PROBABLE UNAUTHORIZED GSOCKET BACKDOOR` → exit `2`
- **50–79** — `INVESTIGATE` → exit `1`
- **<50** — `NO SIGNIFICANT FINDINGS` → exit `0`
- Remote confirmed exposure → exit `3`

Exit codes make it cron-friendly: schedule it with a systemd timer and alert on non-zero.

## Safety rules baked in

- Never reads or prints `GS_*` environment variable **values** (names only).
- Never attempts to use or validate a recovered shared secret against GSRN — that can tip off the operator and constitutes unauthorized access to their channel.
- Read-only: never executes, uploads, or modifies anything on the scanned host.
- Remote mode: GET requests only. Point it **only at infrastructure you own or are explicitly authorized to test**.

## Caveats

- A string/marker hit proves tool **identity, not intent** — authorized admins can legitimately use GSocket. Correlate signals before pulling a host.
- A dormant implant may show no live relay connection; absence of network findings is not proof of cleanliness.
- For forensic-grade confirmation, pair this with Elastic's maintained `Multi_Hacktool_Gsocket` YARA rule over acquired evidence.

## Roadmap

- Signed detection-feed manifests (detection-as-code updates)
- `--report` mode for fleet dashboards
- Broader Linux backdoor family coverage

## License

MIT — see [LICENSE](LICENSE).
