# laptc-infra-blueprint — Hardened Production Linux SRE & DR Blueprint

Sanitized, public infrastructure showcase extracted from the live `laptc.cloud` Ubuntu 24.04 LTS production cluster. This repository demonstrates how a single constrained Linux VPS can run **14 core containers + 5 observability containers (`~177 MiB` RAM)** with automated self-healing, zero-corruption SQLite/Postgres/MariaDB backups (`RPO <= 24h`), and idempotent 6-role Ansible disaster recovery.

> **Security Note:** All production IP addresses, Telegram chat IDs, private tokens, credentials, and host secrets have been replaced with safe placeholders. No live secrets exist in this repository.

---

## Architecture Overview

```mermaid
flowchart TB
    Internet["Internet HTTPS / HTTP3"] --> Caddy["Caddy v2 Edge Proxy (TLS-ALPN-01 · 403 WAF)"]
    Caddy --> Apps["14 Core Containers (weng_network 172.20.0.0/16 · Non-Root / Read-Only)"]
    Kuma["Uptime Kuma 2 (12 Probes: 10 Web + 2 Canary Traps)"] -->|"HMAC Token over Docker Bridge :9099"| Watchdog["Watchdog v3.2 (ThreadingHTTPServer · IP Allowlist)"]
    Watchdog -->|"Two-Phase Restart & WAL Autopilot"| Apps
    Watchdog -->|"Least-Privilege Token Hook"| PB["PocketBase Circuit Breaker (pb_hooks)"]
    Obs["Observability Stack (~177 MiB RAM · 127.0.0.1 only)"] -->|"Scrape /metrics :9099"| Watchdog
    Obs -->|"6 PromQL Rules -> bot_token_file"| TG["Telegram SRE Alerts"]
    Backup["sqlite_online_backup.py + GPG AES-256 (RPO <= 24h)"] --> DR["6-Role Ansible Playbook (restore_vps.yml)"]
```

---

## Repository Structure

```text
laptc-infra-blueprint/
├── ansible/
│   ├── ansible.cfg
│   ├── inventory.example.ini       # Copy to inventory.ini & set <NEW_VPS_IP>
│   ├── group_vars/all.yml          # Cluster topology, GHCR images & smoke endpoints
│   ├── restore_vps.yml             # End-to-end bare-Ubuntu 24.04 DR orchestration
│   └── roles/
│       ├── base_host/              # Swap (vm.swappiness=10, vfs_cache_pressure=50), Docker, rclone, bridge
│       ├── restore_payload/        # Decrypt GPG system snapshot & restore /opt/* + systemd units
│       ├── restore_databases/      # Restore SQLite WAL (preserving UID/GID), MariaDB & PostgreSQL 16
│       ├── deploy_stacks/          # Pull GHCR images (or local build fallback) & bring up stacks
│       ├── observability/          # Provision Prometheus/Grafana/Alertmanager + UID 65534 token file
│       └── post_restore_verify/    # Dynamic UFW Docker bridge rule, enable timers & 12 smoke tests
├── observability/
│   ├── docker-compose.yml          # 5 memory-capped containers (~177 MiB live RSS, 127.0.0.1 only)
│   ├── prometheus.yml              # 4 scrape jobs (node_exporter, cadvisor, prometheus, watchdog)
│   ├── alert_rules.yml             # 6 incident-driven PromQL rules (incl. predict_linear 24h disk)
│   ├── alertmanager.yml            # Telegram receiver using bot_token_file & parse_mode: ""
│   ├── .env.example                # Grafana admin password template
│   └── grafana/                    # Auto-provisioned datasource & laptc-sre-overview dashboard
├── watchdog/
│   ├── watchdog_unified.py         # v3.2.0-sre: ThreadingHTTPServer, IP allowlist, HMAC, /metrics, WAL heal
│   └── circuit_breaker.pb.js       # PocketBase internal hook with dedicated least-privilege token
└── backup/
    └── sqlite_online_backup.py     # Atomic sqlite3.Connection.backup(pages=100) + PRAGMA quick_check
```

---

## Key Engineering Decisions

1. **Sub-200 MiB Observability (`observability/`):**
   - `obs_cadvisor` runs with `--housekeeping_interval=30s --docker_only=true --store_container_labels=false` and disabled high-cardinality collectors (`advtcp,cpu_topology,cpuset,hugetlb,memory_numa,process,referenced_memory,resctrl,sched,tcp,udp`).
   - Combined live RSS across all 5 containers stays at **`~177 MiB`** (well below the 700 MiB budget), while Prometheus (`127.0.0.1:9090`), Alertmanager (`127.0.0.1:9093`), and Grafana (`127.0.0.1:3000`) expose zero public ports (SSH Local Port Forwarding only).
   - Includes 6 PromQL rules mapped directly to past production incidents: `HostHighMemory`, `HostDiskWillFillIn24h` (`predict_linear`), `HostHighInodeUsage`, `ContainerRestartLoop`, `HostSwapMissingOrHigh`, and `WatchdogCircuitBreakerActive`.

2. **Defense-in-Depth Watchdog v3.2 (`watchdog/`):**
   - Upgraded to `ThreadingHTTPServer` so concurrent `/health`, `/metrics`, and `/webhook` calls never block.
   - Protects port `9099` with three independent layers: host UFW restricting access to the Docker bridge gateway, in-process `ipaddress` allowlist (`127.0.0.0/8` & `172.16.0.0/12`), and constant-time `hmac.compare_digest` verification via `WATCHDOG_AUTH_TOKEN`.
   - Automates `PRAGMA wal_checkpoint(TRUNCATE)` when `-wal` exceeds 25 MB while preserving exact `(uid, gid, mode)` ownership on `.sqlite`, `-wal`, and `-shm` files for non-root `read_only: true` containers.

3. **Atomic SQLite Online Backups & 6-Role Ansible DR (`backup/` & `ansible/`):**
   - Replaces unsafe file copies with Python's `sqlite3.Connection.backup(pages=100)` plus `PRAGMA quick_check` (`ok`), eliminating silent WAL corruption under active writes.
   - `ansible/restore_vps.yml` rebuilds a bare Ubuntu 24.04 VPS end-to-end across 6 idempotent roles and finishes with 12 automated localhost HTTP smoke tests.

---

## Quick Start (Local Validation)

```bash
# 1. Validate Python syntax for Watchdog v3.2 and SQLite Online Backup
python3 -m py_compile watchdog/watchdog_unified.py backup/sqlite_online_backup.py

# 2. Validate Observability Compose & configure local placeholders
cd observability
cp .env.example .env
mkdir -p secrets && printf '%s' 'REPLACE_WITH_BOT_TOKEN' > secrets/telegram_bot_token
chmod 600 secrets/telegram_bot_token
# Update chat_id in alertmanager.yml before starting
docker compose config -q

# 3. Validate Ansible playbook syntax (requires ansible-core)
cd ../ansible
cp inventory.example.ini inventory.ini
ansible-playbook -i inventory.ini restore_vps.yml --syntax-check
```

---

## Related Projects & Documentation

- **Read-Only Incident Triage CLI (`261 ms`):** https://github.com/spslabdevops-prog/vps-incident-diag
- **Bilingual SysAdmin & SRE Wiki (11 Labs):** https://wiki.laptc.cloud
- **Full Flagship Case Study & Technical CV:** https://cv.laptc.cloud/blog?lang=en&post=laptc-production-linux-sre-infrastructure-en
