# Sprint 6 — Running the Project with Docker

You can run the **backend (Flask API)** and **frontend (React + Vite)** with one command using Docker Compose. You only need Git and Docker; Python and Node do not have to be installed on your machine.

| Service  | Container           | URL                     |
|----------|---------------------|-------------------------|
| Backend  | `vulnscan-backend`  | http://localhost:8000   |
| Frontend | `vulnscan-frontend` | http://localhost:5174   |

---

## Prerequisites

- [Git](https://git-scm.com/)
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (running)

---

## Quick start

```bash
git clone https://github.com/ebongiorno/Vulnerability-Scanner.git
cd Vulnerability-Scanner

docker compose up --build
```

The first build takes a minute or two. Then open **http://localhost:5174** and log in:

| Username  | Password        |
|-----------|-----------------|
| `analyst` | `vulnscan-demo` |

To stop everything:

```bash
docker compose down
```

### Everyday commands

| Command | What it does |
|---------|--------------|
| `docker compose up --build` | Build the images and start both services, showing their logs in the terminal (Ctrl+C stops them) |
| `docker compose up -d` | Start in the background |
| `docker compose down` | Stop and remove both containers |
| `docker compose logs -f backend` | Follow the backend logs (or `frontend`) |
| `docker compose restart backend` | Restart the backend after editing Python code |
| `docker compose ps` | Show what's running |

Use `--build` the first time and whenever `Backend/requirements.txt` or `frontend/package.json` changes. Otherwise `docker compose up` is enough.

---

## What's in the setup

| File | Purpose |
|------|---------|
| `docker-compose.yml` | Defines both services, their ports, and settings |
| `Backend/Dockerfile` | `python:3.12-slim` image with `requirements.txt` installed; runs `api_server.py` |
| `frontend/Dockerfile` | `node:24-slim` image with `npm ci` already run; runs the Vite dev server |
| `Backend/.dockerignore`, `frontend/.dockerignore` | Keep `node_modules`, caches, and the SQLite database out of the images |

Key settings in `docker-compose.yml`:

- **`HOST=0.0.0.0`** (backend): Flask has to listen on all addresses to be reachable from outside the container.
- **`FRONTEND_ORIGIN=http://localhost:5174`** (backend): the frontend URL the backend accepts requests from (CORS). It must match the URL in your browser.
- **`./Backend:/app` and `./frontend:/app`**: your project folders are mounted into the containers, so they run your current code. Scan history (`Backend/scan_history.sqlite3`) is saved in your project folder and kept between runs.
- **`/app/node_modules`** (frontend): the container keeps its own Linux `node_modules` instead of your machine's, whose Windows/macOS builds of native tools don't run on Linux.

The frontend calls the backend at `http://localhost:8000`, as set in `frontend/.env`. Your **browser** makes those calls, not the container, so `localhost` is the right address.

---

## Checking that the frontend and backend are connected

The **Dashboard** and **History** pages always show some built-in sample scans, even when the backend is off. Seeing data there doesn't prove the two are connected.

To check the connection for real:

1. Log in. Login always goes through the backend.
2. Go to **New Scan** and start a scan.
3. Watch the progress, then open the result. It should also show up in **History**.

`docker compose logs -f backend` should show the requests (`POST /api/auth/login`, `POST /api/scans`, ...).

---

## Configuration

To change a backend setting, edit the `environment:` section of the `backend` service in `docker-compose.yml`, then run `docker compose up -d`.

| Variable                 | Default                         | Purpose |
|--------------------------|---------------------------------|---------|
| `HOST`                   | `0.0.0.0` (set by compose)      | Address Flask listens on |
| `PORT`                   | `8000`                          | Port Flask listens on inside the container |
| `FRONTEND_ORIGIN`        | `http://localhost:5174`         | Allowed frontend URLs (CORS), comma-separated |
| `REQUIRE_AUTH`           | `false`                         | Set `true` to require login for the scan endpoints |
| `AUTH_USERNAME`          | `analyst`                       | Demo login username |
| `AUTH_PASSWORD`          | `vulnscan-demo`                 | Demo login password |
| `AUTH_SECRET`            | random per start                | Key for signing login tokens. Set it so logins stay valid after a restart |
| `AUTH_TOKEN_TTL_SECONDS` | `3600` (1 hour)                 | How long a login token lasts |
| `SCAN_DATABASE_PATH`     | `Backend/scan_history.sqlite3`  | SQLite file for completed scans |

### Changing ports

If port 5174 or 8000 is already in use, change the **left** number in that service's `ports:` entry (e.g. `"5175:5173"`). If you change the frontend port, update `FRONTEND_ORIGIN` to match. If you change the backend port, update `VITE_API_BASE_URL` in `frontend/.env`.

---

## Known limitations of running in Docker

- **Network scanning sees the container's network, not your LAN.** Host discovery (ARP or the neighbor table, via Scapy) runs inside Docker's virtual network, so it won't find devices on your real network. Scanning a specific IP or hostname by TCP still works. For full LAN discovery, run the backend natively with Python (see the main `README.md`).
  - On a **Linux** host you can add `network_mode: host` to the backend service (and remove its `ports:`) to give the container your real network.
- **Code changes:** the backend doesn't auto-reload, so run `docker compose restart backend` after editing Python files. Frontend edits may not hot-reload on Windows/macOS because file-change events don't always pass through to the container. If an edit doesn't show up, run `docker compose restart frontend`.
- Only scan systems you own or have permission to test.

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `port is already allocated` | Something else is using that port. See [Changing ports](#changing-ports). |
| `Conflict. The container name "/vulnscan-backend" is already in use` | A container with that name is still around from an earlier manual `docker run`. Remove it with `docker rm -f vulnscan-backend vulnscan-frontend`. |
| Browser console shows a CORS error | `FRONTEND_ORIGIN` doesn't exactly match the URL in your address bar (check the port, and `localhost` vs `127.0.0.1`). |
| Frontend errors after `package.json` changed | Rebuild: `docker compose down` then `docker compose up --build`. |
| Login fails after restarting the backend | Tokens are signed with a random key each start. Log in again, or set `AUTH_SECRET`. |
