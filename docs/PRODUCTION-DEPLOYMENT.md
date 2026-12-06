# Production deployment

Public URL: https://nms.azrilachdi.web.id

The application and its SQLite data run on the Debian Web NMS VM at `192.168.20.194`. Dashboard and backend Docker ports bind to loopback only. A restricted outbound SSH tunnel from that VM forwards its dashboard port to `127.0.0.1:18080` on the Azure VPS (`20.194.8.143`), where the existing Nginx HTTPS virtual host proxies requests. No application port is opened on the public interface.

## CI/CD

Pushes to `main` run frontend lint, JavaScript tests, frontend build, backend regression tests and access portal checks. A passing build creates revision-labelled dashboard/backend images, smoke-tests the dashboard and publishes the exact tested images plus a SHA-256 manifest in an immutable GitHub release. A root-owned systemd timer on `192.168.20.194` downloads only that release, verifies the checksum and image revision, and applies Docker Compose. It checks container health and that the unauthenticated API returns 401. A failed rollout restores the prior image. The final Actions job verifies the deployed revision and public HTTPS/API behavior.

The server pulls public GitHub releases; no SSH key or password is stored in Actions. Compose, the backend environment file, deployment helper and systemd units are host configuration. Keep all secrets out of Git.

## VM layout

- `/mnt/data/www/nms-dashboard/`: full source checkout, frontend/backend Compose files, and deployment helper.
- `/mnt/data/www/nms-dashboard/backend/.env`: backend secrets, mode 0600, root-owned.
- `/mnt/data/www/nms-dashboard/backend/data/`: SQLite state and encrypted credentials.
- `/var/lib/nms-dashboard-deploy/`: release environment, deployment lock, revision and rollback metadata.
- `/etc/ssh/nms-vps-tunnel`: dedicated private key for the VM-to-VPS port-forward only.
- `/etc/systemd/system/nms-vps-tunnel.service`: persistent outbound tunnel to VPS loopback port 18082.
- `/etc/systemd/system/nms-dashboard-deploy.{service,timer}`: periodic release deployment.
- `/etc/nftables.d/nms-host-guard.nft` and `nms-host-guard.service`: inbound filtering; SSH is allowed only from the management and server subnets. Application ports are loopback-only.

The VPS SSH drop-in is `deploy/nms-vps-tunnel-sshd.conf`. The authorized key for `nms-tunnel` must additionally use `restrict,port-forwarding,permitlisten="127.0.0.1:18082",command="/bin/false"`. This combination permits only the reverse loopback listener. The existing NMS HTTPS virtual host keeps its `/access-api/` location and proxies its `/` location using `deploy/nms-vps-root-location.conf`.

Compose publishes dashboard on VM loopback `127.0.0.1:18082` and backend API on `127.0.0.1:8765`. The tunnel account on the VPS may bind only `127.0.0.1:18080`; the private key cannot open a shell or forward other ports. The frontend-to-backend Docker network is private to the host.

## Security controls

- Dashboard access uses the bootstrapped `admin` account, a generated password of at least 24 characters, opaque revocable sessions and `DASHBOARD_ADMIN_ONLY=true`.
- The reverse proxy validates same-origin API writes, strips Authorization, applies Secure/HttpOnly/SameSite=Strict cookie flags, rejects unknown public hosts, and redirects HTTP to HTTPS.
- Containers run non-root with read-only root filesystems, dropped Linux capabilities, `no-new-privileges`, bounded CPU/memory/PIDs, bounded logs and no published backend port.
- Docker's unauthenticated TCP API is not enabled. Keep management SSH key-based on the public VPS. The VM's SSH service stays private to the LAN.
- The host-level fan-control integration remains unconfigured unless its separate SNMPv3/IPMI/SSH prerequisites and physical safety procedure are deliberately set up.

## Operations

```bash
systemctl status nms-dashboard-deploy.timer nms-vps-tunnel.service
journalctl -u nms-dashboard-deploy.service -n 50 --no-pager
docker compose --project-name nms-dashboard --env-file /var/lib/nms-dashboard-deploy/release.env -f /mnt/data/www/nms-dashboard/compose.yaml ps
cat /var/lib/nms-dashboard-deploy/current-revision
```

To retry a failed revision, remove only `/var/lib/nms-dashboard-deploy/blocked-revision`, then start `nms-dashboard-deploy.service`. To roll back, stop the timer, restore `previous.env`, and apply it to both backend and dashboard Compose projects using the helper's recorded project paths. Keep the timer stopped until a corrected release is available. Do not prune the previous image before verification.

## Initial configuration

Create the backend `.env` on the VM with unique `DASHBOARD_PASSWORD`, `DASHBOARD_ADMIN_PASSWORD`, and `NMS_CREDENTIALS_KEY` values; do not reuse SSH credentials. Enable `DASHBOARD_ENABLED=true` and `DASHBOARD_ADMIN_ONLY=true`. Leave device/API credentials empty until individually configured in the authenticated dashboard. Install and verify the outbound tunnel before enabling the release timer, then verify the HTTPS health page, deployment revision, login, authenticated session, CSRF/origin rejection and logout.
