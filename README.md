# Adaptive Cybersecurity Public Demo

This folder contains a separate, read-only public website for the Adaptive Cyber Attack and Defense Simulation System.

## Safety
- This public demo does not perform scans or security tests.
- It does not accept uploads or execute user-provided files.
- It does not connect to the local SQLite assessment database.
- Keep the operational project running locally in a controlled, authorized lab.

## Run locally
```bash
pip install -r requirements.txt
python app.py
```
Open `http://127.0.0.1:5000`.

## Deploy on Render
Create a new **Web Service** connected to the GitHub repository.
- Root Directory: `public_demo`
- Build Command: `pip install -r requirements.txt`
- Start Command: `gunicorn app:app`

The service exposes a read-only project information page and a simple `/health` status endpoint.
