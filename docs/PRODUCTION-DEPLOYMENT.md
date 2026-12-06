# Production deployment

Public URL: https://nms.azrilachdi.web.id

The app and SQLite state run on the Debian Web NMS VM at `192.168.20.194`. Dashboard, backend and access gateway ports bind to VM loopback only. A restricted outbound SSH tunnel forwards the dashboard to VPS loopback `127.0.0.1:18082` and the access gateway to `127.0.0.1:18080` on Azure VPS `20.194.8.143`. The existing Nginx HTTPS virtual host proxies those local ports. No application port is open on the public interface.

## CI/CD

Pushes to `main` run frontend lint, JavaScript tests, frontend build, backend regression tests and access portal checks, including the Chromium worker smoke test. A passing build publishes the exact tested dashboard, backend, access gateway and browser worker images plus a SHA-256 manifest in an immutable GitHub release. The root-owned systemd timer on `192.168.20.194` downloads only that release, verifies its checksum and image revision, and applies Docker Compose. It checks container health and that the unauthenticated API returns 401. A failed rollout restores the previous image. The final Actions job verifies the deployed revision and public HTTPS/API behavior.

The VM pulls public GitHub releases; no SSH key or password is stored in Actions. Compose, the backend environment file, deployment helper and systemd units are host configuration. Keep all secrets out of Git.

## VM layout

- `/mnt/data/www/nms-dashboard/`: source checkout, frontend/backend Compose files, and deployment helper.
- `/mnt/data/www/nms-dashboard/backend/.env`: backend secrets, mode 0600, root-owned.
- `/mnt/data/www/nms-dashboard/backend/data/`: SQLite state and encrypted credentials.
- `/var/lib/nms-dashboard-deploy/`: release environment, deployment lock, revision and rollback metadata.
- `/etc/ssh/nms-vps-tunnel`: dedicated private key for the VM-to-VPS port-forward only.
- `/etc/systemd/system/nms-vps-tunnel.service`: persistent outbound tunnel to VPS loopback ports 18080 and 18082.
- `/etc/systemd/system/nms-dashboard-deploy.{service,timer}`: periodic release deployment.
- `/etc/theaz_access/` and `/var/lib/theaz_access/`: access gateway policy, broker socket, audit database and ephemeral browser sessions.
- `/etc/nftables.d/nms-host-guard.nft` and `nms-host-guard.service`: inbound filtering; SSH is allowed only from management/server subnets. Application ports are loopback-only.

The VPS SSH drop-in is `deploy/nms-vps-tunnel-sshd.conf`. Its dedicated user accepts public-key auth only, has no shell, and may create reverse listeners only on `127.0.0.1:18080` and `127.0.0.1:18082`. The existing NMS HTTPS virtual host keeps `/access-api/` and proxies `/` using `deploy/nms-vps-root-location.conf`.

Compose publishes the dashboard at VM loopback `127.0.0.1:18082`, backend API at `127.0.0.1:8765`, and access gateway at `127.0.0.1:18083`. Frontend, backend and access gateway share a private Docker network on that host.

## Security controls

- Dashboard login uses the bootstrapped `admin` account, a generated password of at least 24 characters, opaque revocable sessions, and `DASHBOARD_ADMIN_ONLY=true`.
- The reverse proxy validates same-origin API writes, strips Authorization, applies Secure/HttpOnly/SameSite=Strict cookie flags, rejects unknown public hosts and redirects HTTP to HTTPS.
- Containers run non-root with read-only filesystems, dropped capabilities, `no-new-privileges`, bounded CPU/memory/PIDs and bounded logs. Backend API is not public.
- Docker's unauthenticated TCP API is disabled. Public VPS SSH remains key-only. VM SSH is private and filtered to the management/server subnets.
- The access gateway has no Docker socket. A root-owned Unix-socket broker launches only the fixed Chromium image with `network=none`, read-only storage, dropped capabilities and bounded resources. Browser profiles use a 512 MiB ephemeral tmpfs.
- Fan control stays unconfigured until separate SNMPv3/IPMI/SSH prerequisites and the physical safety procedure are completed.

## Operations

```bash
systemctl status nms-dashboard-deploy.timer nms-vps-tunnel.service theaz-access-broker.service
journalctl -u nms-dashboard-deploy.service -n 50 --no-pager
docker ps --filter name=nms-dashboard --filter name=nms-bot --filter name=nms-access
cat /var/lib/nms-dashboard-deploy/current-revision
```

To retry a failed release, remove only `/var/lib/nms-dashboard-deploy/blocked-revision`, then start `nms-dashboard-deploy.service`. For rollback, stop the timer, restore `previous.env`, and apply it to the backend, dashboard and access Compose projects using the helper's paths. Keep the timer stopped until a corrected release is available. Do not prune the previous image before verification.

## Initial configuration

Create the backend `.env` with unique `DASHBOARD_PASSWORD`, `DASHBOARD_ADMIN_PASSWORD`, and `NMS_CREDENTIALS_KEY` values; do not reuse SSH credentials. Set `DASHBOARD_ENABLED=true` and `DASHBOARD_ADMIN_ONLY=true`. Telegram and device/API credentials may remain unset until configured separately. Install and verify the outbound tunnel before enabling the release timer. Then check HTTPS health, revision metadata, login, authenticated session, cross-origin rejection, logout and the access gateway health endpoint.
