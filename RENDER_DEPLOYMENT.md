# Deploy SmartDLP 2.0 on Render (free demo)

## Important limitations
- Render Free web services sleep after 15 minutes without traffic and may take about a minute to wake.
- The free service filesystem is ephemeral. SQLite data and uploaded/local files can be lost on restart, spin-down, or redeploy.
- This package is intended for an educational demo with synthetic data, not production use.
- The endpoint scanner runs on the computer hosting the Python process. On Render, it scans the Render Linux container, not your personal Windows computer. Windows Defender checks are not available there.

## 1. Upload this project to GitHub
1. Extract this ZIP.
2. Create a new **private** GitHub repository.
3. Upload the extracted project files and folders to the repository root.
4. Do not upload `.env`, `.venv`, or any local database file.

## 2. Create the Render service
1. Sign in at https://render.com/.
2. Choose **New + → Blueprint** (or **New + → Web Service**).
3. Connect your GitHub account and select the repository.
4. If using Blueprint, Render reads `render.yaml`. If creating a Web Service manually, set:
   - Runtime: Python 3
   - Build command: `pip install -r requirements.txt`
   - Start command: `gunicorn main_run:app`
   - Instance type: Free
5. Deploy and wait for the build to finish. Render will provide a URL ending in `.onrender.com`.

## 3. Demo login
Use the demo accounts documented in `README.md`. These are public-demo credentials and must not be reused elsewhere. For a public presentation, consider changing/removing demo accounts and avoid entering real personal or company data.

## 4. SQLite warning
This free configuration uses the app's default SQLite database. It is suitable only for a temporary demo. Database changes can disappear when the free service restarts, spins down, or redeploys. For persistent data, use a managed database with an appropriate paid or otherwise persistent plan, and configure `DATABASE_URL`.

## 5. Endpoint scanner limitation
The endpoint scanner checks the machine where the Flask server executes. Once hosted on Render, it will inspect the Render container, not your own Windows PC. Run the scanner locally on your own authorized Windows computer if you need the Windows Defender and local startup-folder checks.

## 6. Security
- Keep the GitHub repository private while preparing the deployment.
- Never commit `.env` or real credentials.
- Use a strong secret key (the Blueprint generates one).
- This is a prototype, not a production-certified DLP/EDR system.
