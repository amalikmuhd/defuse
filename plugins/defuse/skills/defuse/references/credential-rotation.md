# Credential rotation checklist

Do the GitHub part **from a clean device** (phone, another computer) before trusting any new login on the affected machine. Everything the infected machine stored or could read is assumed stolen.

## 1. GitHub (first)
1. **Look before revoking:** https://github.com/settings/security-log. Screenshot unfamiliar entries (tokens created, keys added, OAuth grants, unknown IPs). Revoking changes the log.
2. Change the password: https://github.com/settings/security. Revoke every session you don't recognise (or all).
3. Delete every token: https://github.com/settings/tokens (classic) and https://github.com/settings/personal-access-tokens (fine-grained).
4. Delete every SSH and GPG key: https://github.com/settings/keys. (Defuse can do this with `gh api -X DELETE user/keys/<id>` / `user/gpg_keys/<id>` after approval.)
5. Revoke OAuth and GitHub Apps on both tabs of https://github.com/settings/applications, plus https://github.com/settings/installations. Revoking "GitHub CLI" logs out old `gh` sessions, so do it **before** logging `gh` in again.
6. 2FA on, with an authenticator app or passkey (not SMS). Regenerate recovery codes.
7. Check https://github.com/settings/emails lists only your addresses.
8. Ask the admins of orgs you belong to to check their audit logs and remove deploy keys you added.

Then on the cleaned machine: `gh auth login` (web flow) with the smallest scopes needed.

## 2. Keys and tokens on disk
- SSH private keys (`~/.ssh/id_*`, `*.pem`, `*.key`, cloud-generated `ssh-key-YYYY-MM-DD.key`): remove their public halves from every server (`~/.ssh/authorized_keys`) and cloud console, then delete the files.
- npm/pnpm/yarn tokens in `~/.npmrc`, `~/.yarnrc.yml`: revoke at npmjs.com → Access Tokens.
- Cloud CLIs: AWS (`~/.aws/credentials`, IAM → Users → Security credentials → deactivate + delete access keys; check Billing for surprise usage), GCP (`gcloud auth revoke`, rotate service-account keys), Azure, Vercel, Netlify, Cloudflare, DigitalOcean, Supabase, Firebase.
- Database users: MongoDB Atlas (Database Access → Edit Password; Network Access → remove `0.0.0.0/0` and unknown IPs), Postgres, Redis.

## 3. Every `.env` the machine could read
Payment keys (Stripe, Paystack, Flutterwave), email/SMS (SES, SendGrid, Twilio), storage (S3, R2), JWT/session secrets, OAuth client secrets, webhook secrets. Rotate at the provider, then update **hosting dashboards and CI secrets** too.

## 4. Deploy platforms and CI
If any platform built an infected commit (Vercel, Netlify, DigitalOcean App Platform, Render, GitHub Actions, self-hosted runners), the loader ran **there** with that platform's environment. Rotate every secret configured on it, and check self-hosted runners like any other infected machine.

## 5. Browser and password manager
The final stage is fetched live and may steal browser data. Change important saved passwords (email first: it resets everything else), sign out other sessions on Google/Apple/Microsoft, and change the master password of any password database that was unlocked on the machine.

## 6. Crypto
If any wallet (extension, desktop app, seed phrase in a file) was on the machine: create a **new** wallet on a clean device and move funds. Don't reuse the old seed.
