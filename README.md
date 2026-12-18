# PILK: Powder Into Liquid Knowledgebase

Review site for whey protein combos (any whey type, any mixer). Runs on Cloudflare Pages (static page + Pages Functions) with a D1 database. Deploys automatically from GitHub. Target URL: `https://pilk.jamesrcole.org`.

## Files

```
pilk/
├── .gitignore
├── wrangler.toml                  Pages project config + D1 binding
├── schema.sql                     D1 table definition
├── public/index.html              Dashboard, review list, submit form
└── functions/api/
    ├── reviews.js                 GET list, POST new review
    └── reviews/[id].js            DELETE review (admin only)
```

## Deploy through GitHub

Cloudflare Pages watches the GitHub repo. Every push to `main` deploys to production. Pushes to other branches get their own preview URL.

### 1. Create the database (one time, from your machine)

```
npm install -g wrangler
wrangler login
wrangler d1 create pilk
```

Copy the `database_id` it prints into `wrangler.toml`, replacing `REPLACE_WITH_YOUR_D1_DATABASE_ID`. The ID is not a secret, so it is safe to commit.

Then create the table:

```
wrangler d1 execute pilk --remote --file=schema.sql
```

### 2. Push to GitHub

Create an empty repo on GitHub (no README, no .gitignore, no license), for example `seven-obelisks/pilk`. Then from the `pilk` folder:

```
git add wrangler.toml
git commit -m "Set D1 database ID"
git remote add origin git@github.com:seven-obelisks/pilk.git
git push -u origin main
```

The folder is already a Git repo with an initial commit on `main`.

### 3. Connect Cloudflare Pages to the repo

In the Cloudflare dashboard: Workers & Pages > Create > Pages > Connect to Git. Pick the `pilk` repo, then set:

| Setting | Value |
|---|---|
| Project name | `pilk` |
| Production branch | `main` |
| Framework preset | None |
| Build command | (leave empty) |
| Build output directory | `public` |

Save and Deploy. Cloudflare reads `wrangler.toml` from the repo and attaches the D1 database as `DB`.

Important: create the project this way, through Connect to Git. A Pages project created with `wrangler pages project create` or direct upload cannot be switched to GitHub later. If one already exists named `pilk`, delete it first.

### 4. Add the secrets

Workers & Pages > pilk > Settings > Variables and Secrets. Add both as type Secret, for Production (and Preview if you want admin there too):

* `ADMIN_TOKEN`: enables deleting reviews.
* `IP_SALT`: salts the hashed IPs used for rate limiting.

Use long random strings for both, for example from `openssl rand -hex 32`. Then go to Deployments and retry the latest deployment, or push any commit, so the secrets take effect.

### 5. Attach the subdomain

Workers & Pages > pilk > Custom domains > Set up a custom domain > `pilk.jamesrcole.org`.

* If jamesrcole.org DNS is on Cloudflare, it creates the CNAME for you.
* If DNS is elsewhere, add a CNAME record at your DNS host: `pilk` → `pilk.pages.dev`.

This does not touch whatever currently serves jamesrcole.org itself.

### After setup

Edit, commit, push. Cloudflare deploys within a minute or two. Build logs are under Workers & Pages > pilk > Deployments.

Note: preview deployments (non-`main` branches) use the same D1 database as production. Reviews submitted on a preview URL land in the live data.

Schema changes are not applied by a push. Run them yourself with `wrangler d1 execute pilk --remote --file=...` before pushing code that depends on them.

## Moderation

Visit `https://pilk.jamesrcole.org/?admin=YOUR_ADMIN_TOKEN` once. The token is stored in that browser and removed from the URL. Delete buttons then appear on each review. To log out, clear site data for the domain.

## Abuse protection included

* Hidden honeypot field silently drops basic bots.
* Rate limit: 5 reviews per IP per 10 minutes (IPs are stored only as salted SHA-256 hashes).
* Server-side validation and length limits on every field.
* All user text is rendered with `textContent`, so no HTML injection.

If spam becomes a problem, the next step is adding Cloudflare Turnstile to the form.

## Local testing

```
npm install -D wrangler
npx wrangler d1 execute pilk --local --file=schema.sql
npx wrangler pages dev
```

Open `http://localhost:8788`. Local mode uses a separate local database, not production.

## Tuning

* Categories: edit `CATEGORIES` in `functions/api/reviews.js`. The form reads them from the API.
* Rate limit: `RATE_LIMIT_COUNT` and `RATE_LIMIT_MINUTES` in the same file.
* Whey type suggestions: edit `WHEY_TYPES` in `functions/api/reviews.js`. Users can also type any whey type not on the list.
* A combo is a whey type plus a mixer, matched case insensitive. "Vanilla + Diet Coke" and "vanilla + diet coke" count as one combo, shown with the first-submitted spelling. The form suggests existing names to keep them consistent.
