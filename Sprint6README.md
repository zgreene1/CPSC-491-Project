# Sprint 6 — Running the Project with Docker

This guide runs the **backend (Flask API)** and **frontend (React + Vite)** in Docker containers. You only need Git and Docker; Python and Node do not have to be installed on your machine.

| Service  | Container           | URL                     |
|----------|---------------------|-------------------------|
| Backend  | `vulnscan-backend`  | http://localhost:8000   |
| Frontend | `vulnscan-frontend` | http://localhost:5174   |

> The frontend uses port **5174** so it doesn't clash with anything else already running on 5173. Use any free port you like, but if you change it, update `FRONTEND_ORIGIN` on the backend to match (see [Configuration](#configuration)).

---

## Prerequisites

- [Git](https://git-scm.com/)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (running)

Check Docker is up:

```bash
docker info --format '{{.ServerVersion}}'
```

---

## 1. Clone the repo

```bash
git clone https://github.com/zgreene1/CPSC-491-Project.git
cd CPSC-491-Project
```

All commands below are run from the **repo root**.

---

## 2. Start the backend

The `Backend/` folder is mounted into a `python:3.12-slim` container. On startup, the container installs `requirements.txt` and runs `api_server.py`.

**macOS / Linux / Git Bash:**

```bash
docker run -d --rm --name vulnscan-backend \
  -p 8000:8000 \
  -v "$(pwd)/Backend:/app" -w /app \
  -e HOST=0.0.0.0 \
  -e FRONTEND_ORIGIN=http://localhost:5174 \
  -e PYTHONUNBUFFERED=1 \
  python:3.12-slim \
  sh -c "pip install -q -r requirements.txt && python api_server.py"
```

> **Git Bash on Windows:** put `MSYS_NO_PATHCONV=1` at the start of the command (`MSYS_NO_PATHCONV=1 docker run ...`). Without it, Git Bash rewrites `/app` into a Windows path.

**Windows PowerShell:**

```powershell
docker run -d --rm --name vulnscan-backend `
  -p 8000:8000 `
  -v "${PWD}\Backend:/app" -w /app `
  -e HOST=0.0.0.0 `
  -e FRONTEND_ORIGIN=http://localhost:5174 `
  -e PYTHONUNBUFFERED=1 `
  python:3.12-slim `
  sh -c "pip install -q -r requirements.txt && python api_server.py"
```

Why these settings:

- `HOST=0.0.0.0` makes Flask listen outside the container. The default `127.0.0.1` can't be reached from your machine.
- `FRONTEND_ORIGIN` sets which frontend URL the backend accepts requests from (CORS). It must match the frontend's URL exactly.

Wait about 10–20 seconds for `pip install`, then check it's up:

```bash
curl http://localhost:8000/api/scans
```

A JSON response (even an empty list) means the backend is running. Follow the logs with `docker logs -f vulnscan-backend`.

---

## 3. Start the frontend

The `frontend/` folder is mounted into a `node:24-slim` container. It runs `npm ci` and then the Vite dev server.

**macOS / Linux / Git Bash** (add `MSYS_NO_PATHCONV=1` in front on Git Bash):

```bash
docker run -d --rm --name vulnscan-frontend \
  -p 5174:5173 \
  -v "$(pwd)/frontend:/app" \
  -v /app/node_modules \
  -w /app \
  node:24-slim \
  sh -c "npm ci && npx vite --host 0.0.0.0 --port 5173"
```

**Windows PowerShell:**

```powershell
docker run -d --rm --name vulnscan-frontend `
  -p 5174:5173 `
  -v "${PWD}\frontend:/app" `
  -v /app/node_modules `
  -w /app `
  node:24-slim `
  sh -c "npm ci && npx vite --host 0.0.0.0 --port 5173"
```

Why these settings:

- `-v /app/node_modules` gives the container its own `node_modules`. Without it, the container would use your machine's `node_modules`, whose Windows/macOS builds of native tools (Vite, oxlint) don't run on Linux.
- `--host 0.0.0.0` makes Vite reachable from outside the container.
- `-p 5174:5173` makes the container's port 5173 available on your machine as port 5174.

The frontend reads the backend URL from `frontend/.env`:

```
VITE_API_BASE_URL=http://localhost:8000
```

Leave it as is. Your **browser** makes the API calls, not the container, so `localhost:8000` is the right address.

The first start takes about 30–60 seconds while `npm ci` runs. Then open **http://localhost:5174**.

---

## 4. Log in

| Username  | Password        |
|-----------|-----------------|
| `analyst` | `vulnscan-demo` |

These are the backend's built-in demo credentials. To change them, see [Configuration](#configuration).

---

## 5. Check that the frontend and backend are connected

The **Dashboard** and **History** pages always show some built-in sample scans, even when the backend is off. Seeing data there doesn't prove the two are connected.

To check the connection for real:

1. Log in. Login always goes through the backend.
2. Go to **New Scan** and start a scan.
3. Watch the progress, then open the result. It should also show up in **History**.

The backend logs should show the requests:

```bash
docker logs -f vulnscan-backend
# ... "POST /api/auth/login HTTP/1.1" 200 -
# ... "POST /api/scans HTTP/1.1" ...
```

---

## Stopping

```bash
docker stop vulnscan-frontend vulnscan-backend
```

Both containers were started with `--rm`, so stopping them also removes them. Run steps 2 and 3 again to restart.

---

## Configuration

Set these backend environment variables with extra `-e NAME=value` flags on the `docker run` command:

| Variable                 | Default                                | Purpose |
|--------------------------|----------------------------------------|---------|
| `PORT`                   | `8000`                                 | Port Flask listens on inside the container |
| `HOST`                   | `127.0.0.1`                            | **Must be `0.0.0.0` in Docker** |
| `FRONTEND_ORIGIN`        | `http://localhost:5173,<netlify url>`  | Allowed frontend URLs (CORS), comma-separated |
| `REQUIRE_AUTH`           | `false`                                | Set `true` to require login for the scan endpoints |
| `AUTH_USERNAME`          | `analyst`                              | Demo login username |
| `AUTH_PASSWORD`          | `vulnscan-demo`                        | Demo login password |
| `AUTH_SECRET`            | random per start                       | Key for signing login tokens. Set it so logins stay valid after a restart |
| `AUTH_TOKEN_TTL_SECONDS` | `3600` (1 hour)                        | How long a login token lasts |
| `SCAN_DATABASE_PATH`     | `Backend/scan_history.sqlite3`         | SQLite file for completed scans |

Because `Backend/` is mounted into the container, the scan history database is saved in your local `Backend/` folder and kept across restarts.

---

## Known limitations of running in Docker

- **Network scanning sees the container's network, not your LAN.** Host discovery (ARP or the neighbor table, via Scapy) runs inside the container's virtual network, so it won't find devices on your real network. Scanning a specific IP or hostname by TCP still works. For full LAN discovery, run the backend natively with Python (see the main `README.md`).
  - On a **Linux** host you can add `--network host` (and remove `-p 8000:8000`) to give the container your real network.
- **Code changes:** the frontend picks up edits immediately (Vite hot reload). The backend doesn't auto-reload, so restart it after editing Python files with `docker restart vulnscan-backend`.
- Only scan systems you own or have permission to test.

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `port is already allocated` | Something else is using that port. Change the left side of `-p` (e.g. `-p 5175:5173`) and update `FRONTEND_ORIGIN` to match. |
| Browser console shows a CORS error | `FRONTEND_ORIGIN` doesn't exactly match the URL in your address bar (check the port, and `localhost` vs `127.0.0.1`). |
| `curl localhost:8000` gets no response | The backend is still installing, or `HOST=0.0.0.0` is missing. Check `docker logs vulnscan-backend`. |
| Frontend fails with a rolldown/oxc native-binding error | The `-v /app/node_modules` flag is missing. |
| Git Bash: `/app` becomes `C:/Program Files/Git/app` | Put `MSYS_NO_PATHCONV=1` in front of the command. |
| Login fails after restarting the backend | Tokens are signed with a random key each start. Log in again, or set `AUTH_SECRET`. |
