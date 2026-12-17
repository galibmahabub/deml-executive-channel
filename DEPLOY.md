[DEPLOY.md](https://github.com/user-attachments/files/36520974/DEPLOY.md)
# Deploying DEML Student Body — NSU

## 1. Local Development
```bash
npm install
npm run dev
```
Open `http://localhost:4000` in your browser. On first boot, the server prints the generated `president` username and password to the console.

## 2. Production Environment Variables (Render / Node.js)
Copy `.env.example` as a reference and configure the following environment variables in your host dashboard:

| Variable | Required | Description |
| :--- | :--- | :--- |
| `NODE_ENV` | Yes | Set to `production` |
| `PORT` | Auto | Provided automatically by Render (defaults to `4000`) |
| `JWT_SECRET` | Yes | Strong 32+ byte random secret for signing session JWTs |
| `DATA_ENCRYPTION_KEY` | Yes | Strong 32+ byte random secret for AES-256-GCM encryption of `data/store.json` |
| `PRESIDENT_PASSWORD` | Recommended | Initial password for the seeded `president` account on first boot |
| `ALLOWED_ORIGIN` | Optional | Comma-separated list of allowed origins (e.g., `https://your-app.onrender.com`) |

Generate secrets with:
```bash
openssl rand -base64 32
```

## 3. Deploying on Render
1. Push this repository to GitHub (`.gitignore` excludes `node_modules/`, `.env`, and `data/`).
2. Create a new **Web Service** on Render connected to the repository.
3. Set **Build Command** to `npm install` and **Start Command** to `npm start`.
4. Add the required environment variables listed above.
5. Deploy.

> **Note on Persistence:** `data/store.json` survives process restarts and sleep/wake cycles on the same container, but does not survive a full redeploy on ephemeral free-tier disks. Use a persistent disk or migrate `loadState()`/`saveState()` to PostgreSQL if durability across redeploys is required.
