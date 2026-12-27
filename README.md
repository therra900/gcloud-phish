# gcloud-phish

A local demo page that imitates the Google Cloud / Google account sign-in
flow in three steps: email, password, then 2-Step Verification (6-digit
code). Captured credentials (email, password, 2FA code) are stored in
`credentials.json`. After submitting the code, the browser is redirected
to the real Google Cloud console.

## Use only on systems you own or are authorized to test.

## Run

```powershell
node server.js
```

- Default: http://127.0.0.1:3000
- Optional env vars: `PORT`, `HOST`
  (e.g. `$env:PORT=3001; node server.js`)

## Flow

1. Victim enters email → client-side step change
2. Victim enters password → `POST /login` (saved, `pending2fa: true`)
3. Victim enters 6-digit code → `POST /verify-2fa` (code added to the
   same entry, `pending2fa: false`) → redirect to real Google Cloud

## Output

Captured entries are appended to `credentials.json`:

```json
[
  {
    "id": "...",
    "timestamp": "...",
    "email": "...",
    "password": "...",
    "totpCode": "...",
    "pending2fa": false,
    "userAgent": "...",
    "ip": "...",
    "completedAt": "..."
  }
]
```

`pending2fa: true` means the password was captured but the victim never
completed the 2FA step.

## Files

- `server.js` - HTTP server + credential logging (`/login`, `/verify-2fa`)
- `public/index.html` - Google-style premium sign-in page with 2FA step
- `credentials.json` - captured credentials

