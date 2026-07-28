# Scam Awareness Portal (Local)

A local full-stack app matching your flowchart: Home, Scam Types, Scam Checker,
Report Scam, Safety Tips, Latest Alerts, and Emergency Contacts.

- **Backend:** Node.js + Express, JSON-file storage (no database credentials needed)
- **Frontend:** Plain HTML/CSS/JS single-page app, served by the same backend

## How to run

1. Make sure [Node.js](https://nodejs.org) (v16+) is installed.
2. Open a terminal in the `backend` folder:
   ```
   cd backend
   npm install
   npm start
   ```
3. Open your browser at: **http://localhost:5000**

That's it — one server serves both the API and the frontend, so there's
nothing else to configure and no login/credentials involved.

## Project structure

```
scam-awareness-app/
├── backend/
│   ├── server.js          # Express server + scam-checker heuristic engine + API routes
│   ├── package.json
│   └── data/
│       ├── scamTypes.json     # Scam Types content
│       ├── safetyTips.json    # Safety Tips content
│       ├── alerts.json        # Latest Alerts content
│       └── reports.json       # Created automatically to store submitted reports
└── frontend/
    ├── index.html          # All pages (Home, Scam Types, Scam Checker, Report, Tips, Alerts)
    ├── style.css
    └── app.js              # Fetches from the API and renders each page
```

## API endpoints

| Method | Route                     | Purpose                                   |
|--------|----------------------------|--------------------------------------------|
| GET    | /api/scam-types            | List of scam types with details/examples  |
| GET    | /api/safety-tips           | Prevention guideline groups                |
| GET    | /api/alerts                | Latest scam alerts, newest first           |
| POST   | /api/scam-checker          | Analyze `{ input, inputType }` for risk    |
| POST   | /api/report                | Submit a scam report                       |
| GET    | /api/reports                | List all submitted reports (local admin view) |
| GET    | /api/emergency-contacts    | Cyber crime helpline / emergency numbers   |

## About the Scam Checker

This uses a **rule-based heuristic** (keyword matching, suspicious URL
patterns, urgency language, requests for sensitive info) to flag content as
`Likely Safe`, `Suspicious`, or `Highly Suspicious` with an explanation. It's
a demonstration tool for awareness — not a substitute for official
verification or antivirus/anti-phishing software.

## Notes

- No authentication/credentials are used anywhere, as requested — this is
  meant strictly for local, personal use.
- Reports are stored in `backend/data/reports.json`. Delete that file (it
  will be recreated empty) to reset submitted reports.
- To change the port, set the `PORT` environment variable before `npm start`.
