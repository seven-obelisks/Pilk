# PILK: Powder Into Liquid Knowledgebase

Review site for protein powder combos (any brand, any flavor, whey or vegan, any mixer). Anyone can read reviews. Only people with an account can post, and accounts require an invite code from the admin.

Runs as a Cloudflare Worker with static assets and a D1 database. Deploys automatically from GitHub (`seven-obelisks/Pilk`). Target URL: `https://pilk.jamesrcole.org`.

## Files

```
Pilk/
├── .gitignore
├── wrangler.toml                  Worker config: entry point, static files, D1 binding
├── schema.sql                     Full schema for a NEW database
├── migrations/
│   ├── 0003_accounts.sql          Adds accounts to an EXISTING database
│   ├── 0004_brand.sql             Adds powder brand to reviews
│   └── 0005_vegan.sql             Adds vegan flag and review editing
├── public/index.html              Dashboard, reviews, sign-in, admin panel
└── src/worker.js                  API: reviews, accounts, admin
```

## How access works

* Reading: public. No sign-in needed.
* Posting: requires an account. Accounts are created only with an invite code from the admin.
* Creating an account: Sign in > Use a code. Enter the invite code, pick a username and a password (10+ characters). The code then stops working.
* Signing in: username and password, on any device. A sign-in lasts 90 days or until Sign out.
* Reviews are posted under the username.
* Ratings go from 1 to 10 in steps of 0.5.
* A signed-in user can edit their own reviews (Edit button on the card). Edited reviews show "(edited)". Reviews posted before accounts existed have no owner and cannot be edited, only deleted by the admin.
* Forgotten password: the admin creates a reset code for that account. The user enters it under Use a code and picks a new password. This signs them out everywhere else.
* Invite and reset codes expire after 14 days.

## Admin

1. Visit `https://pilk.jamesrcole.org/?admin=YOUR_ADMIN_TOKEN` once. The token is stored in that browser and removed from the URL.
2. The Admin panel appears. Delete buttons appear on reviews.
3. Create an invite for yourself first, then use it to make your own account.

Admin panel:

* **Create invite:** type who it is for. The code appears once. Copy it and send it to the person.
* **Revoke:** cancels an unused invite or reset code.
* **Reset password:** makes a reset code for that account. Send it to the person.
* **Deactivate / Activate:** blocks or restores an account. Deactivating signs them out everywhere. Their reviews stay.

To remove admin from a browser, clear site data for the domain.

## Secrets

Set in Cloudflare: Workers & Pages > pilk > Settings > Variables and Secrets. Type: Secret.

* `ADMIN_TOKEN`: required for all admin actions.
* `IP_SALT`: salts hashed IPs used for rate limiting.

Generate values with `openssl rand -hex 32`. Secrets are kept across deploys. Never put them in `wrangler.toml`.

## Deploying changes

Edit in VS Code, commit, Sync Changes. Cloudflare builds and deploys from `main`.

Database changes are not applied by a push. Run them yourself first:

```
wrangler d1 execute pilk --remote --file=migrations/<file>.sql
```

## Security

* Passwords are hashed with PBKDF2-SHA256 (100,000 iterations, random salt per password).
* Invite and reset codes have 80 bits of randomness, are single use, and are stored only as SHA-256 hashes.
* Sessions are random 256-bit tokens in an HttpOnly, Secure, SameSite=Lax cookie. Only their hashes are stored.
* Sign-in and code attempts: 10 failures per IP per 15 minutes, then a lockout for the rest of the window.
* Posting rate limit: 5 reviews per IP per 10 minutes. IPs are stored only as salted hashes.
* Server-side validation and length limits on every field.
* All user text is rendered with `textContent`, so no HTML injection.

## Local testing

```
npm install -D wrangler
npx wrangler d1 execute pilk --local --file=schema.sql
printf 'ADMIN_TOKEN=testadmin\nIP_SALT=testsalt\n' > .dev.vars
npx wrangler dev
```

Open `http://localhost:8787/?admin=testadmin`. Local mode uses a separate local database. `.dev.vars` is ignored by Git.

## Tuning (in `src/worker.js`)

* `CATEGORIES`: mixer categories shown in the form and filter.
* `WHEY_TYPES`: suggested protein flavors. Users can type others.
* `RATE_LIMIT_COUNT`, `RATE_LIMIT_MINUTES`: posting rate limit.
* `LOGIN_FAIL_LIMIT`, `LOGIN_FAIL_MINUTES`: sign-in lockout.
* `INVITE_DAYS`, `SESSION_DAYS`, `PASSWORD_MIN`: code expiry, sign-in length, password length.
* Brand is required on new reviews. Rankings combine brands: a combo is a protein flavor plus a mixer. Each review shows its brand, and the list can be filtered by brand. Reviews from before brands were added show "Unknown brand".
* Vegan is an optional checkbox on each review. The review list can be filtered to vegan only or not vegan only. Reviews from before this was added count as not vegan.
* A combo is a protein flavor plus a mixer, matched case insensitive, shown with the first-submitted spelling.
