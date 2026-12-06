# Production access portal on the Web NMS VM

The portal uses the same tested release as the NMS dashboard and backend. The gateway listens only on VM loopback `127.0.0.1:18083`; the restricted VM-to-VPS SSH tunnel maps it to VPS loopback `127.0.0.1:18080`. The public Nginx NMS virtual host keeps its existing `/access-api/` WebSocket location. The browser worker has no network interface, no published port, no Docker socket and no NMS database mount.

## Host setup

Run these steps on `192.168.20.194` as root after Docker is installed and the repository is present at `/mnt/data/www/nms-dashboard`.

1. Create group `theaz-access` with GID 31000 only if that GID is unused. Create `/var/lib/theaz_access/{sessions,audit}` owned by `31000:31000`, mode 0700.
2. Install `access/theaz_access` at `/opt/theaz_access`; create `/opt/theaz_access/venv` and install `access/requirements.txt` into it.
3. Install `access/targets.json`, `access/worker/seccomp.json`, and `deploy/access/broker.env.example` as root-owned files in `/etc/theaz_access/`. Set `broker.env` mode 0600. Set `ACCESS_INVENTORY_DB=/mnt/data/www/nms-dashboard/backend/data/platform.sqlite3` and `ACCESS_WORKER_IMAGE=theaz-access-worker:<40-character-release-commit>`.
4. Install `deploy/access/var-lib-theaz_access-sessions.mount` and `deploy/access/theaz-access-broker.service` in `/etc/systemd/system/`. Confirm the broker unit's read-only database path is `/mnt/data/www/nms-dashboard/backend/data/platform.sqlite3`. Validate both units with `systemd-analyze verify`.
5. Add the portal Compose service from `deploy/access/compose.yaml` and the backend override from `deploy/access/backend.override.yaml` to the deployment checkout. The Compose gateway joins only `nms-bot_default`; it does not depend on Nginx Proxy Manager's Docker network.
6. Ensure `/var/lib/nms-dashboard-deploy/access-worker-image` contains the matching `theaz-access-worker:<commit>` image. Add `NMS_ACCESS_GATEWAY_IMAGE=theaz-access-gateway:<commit>` to `release.env` and create `/etc/theaz_access/enabled` only after the broker, mount, targets, seccomp policy, and exact CI release images are installed.
7. Start the deployment helper. It recreates only the backend, dashboard and access gateway Compose projects; all services use immutable CI images labelled with the same commit. The public Nginx access location points to VPS loopback port 18080, which is restricted to the reverse SSH tunnel.

## Verify and roll back

Confirm `nms-dashboard`, `nms-bot`, and `nms-access` are healthy; verify dashboard `/healthz`, revision metadata, anonymous API 401 and cross-origin write 403. From an authenticated admin session, check the access catalog, open/close one approved target, and confirm the worker uses `network=none` and has no published ports. Check that only audit metadata is recorded.

For rollback, stop the deployment timer, remove `/etc/theaz_access/enabled`, restore the previous release environment, and run the deployment helper. It restores the previous dashboard/backend images without the access override. Stop the access Compose project and broker, then verify no `theaz-access-*` workers remain before unmounting the ephemeral session tmpfs. Keep the private audit directory for investigation.

Native device login and device-specific actions remain unverified until tested against their own interfaces and accounts. A reachable login page is not proof that authentication, console, or file transfer works.
