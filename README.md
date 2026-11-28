# PRM SecGuard

Rule-based alerts on Pterodactyl `activity_logs` (`meta.kind`: `hosting` | `game`). Optional host firewall export (nftables / firewalld) and Cloudflare-only HTTP/HTTPS presets.

Rules cover file/backup bursts, SFTP/API anomalies, off-hours power, auth failures, subuser/lateral access, and console sampling. Per-server baselines can raise thresholds from 7-day averages.

Endpoints: `/extensions/prmsecguard/report`, `/fleet?token=…`, `/console-sample`, `/firewall` (+ `apply`, `cf-only`, `script`).

## Install

```bash
blueprint -install prmsecguard
```
