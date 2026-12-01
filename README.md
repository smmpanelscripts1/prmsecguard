# PRM SecGuard

Rule-based alerts on Pterodactyl `activity_logs` (`meta.kind`: `hosting` | `game`). Admin audit for Server/Node/Egg/Nest/User create-update-delete (fills gaps activity_logs miss). Optional host firewall export (nftables / firewalld) and Cloudflare-only HTTP/HTTPS presets.

Rules cover file/backup bursts, SFTP/API anomalies, off-hours power, auth failures, subuser/lateral access, and console sampling. Per-server baselines can raise thresholds from 7-day averages.

Endpoints: `/extensions/prmsecguard/report`, `/fleet?token=…`, `/console-sample`, `/admin-audit`, `/firewall` (+ `apply`, `cf-only`, `script`).

## Install

```bash
blueprint -install prmsecguard
```
