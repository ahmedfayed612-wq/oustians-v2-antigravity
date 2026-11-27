# Oustians V2 – Phase 1 (Identity, Authentication, Trust & Administration)

## Overview
This repository contains the **Phase 1** implementation of the Oustians V2 application. The focus is on:
- User identity and authentication via Supabase.
- Trust & administration features (admin roles, RLS policies).
- Internationalisation (English & Arabic) with locale JSON files.
- A fully working Vercel deployment.

The project follows the **Oustians V2 – Repository Engineering Rules** (see `AGENTS.md`). All UI strings are stored in `messages/*.json`; no hard‑coded text is present.

## Getting Started
```bash
# Clone the repo
git clone https://github.com/ahmedfayed612-wq/oustians-v2-antigravity.git
cd oustians-v2-antigravity

# Install dependencies
npm ci

# Set environment variables (see .env.example)
cp .env.example .env.local
# Edit .env.local with your Supabase credentials and any other secrets.

# Disable Turbopack (required for this project)
# The environment variable is set in vercel.json for Vercel builds.
# For local development you can also export it:
export NEXT_DISABLE_TURBOPACK=1

# Run the dev server
npm run dev
```

## Build & Deploy
```bash
# Build (classic Next.js builder)
npm run build

# Deploy to Vercel (production)
# The Vercel CLI will read the `vercel.json` which disables Turbopack.
npx vercel --prod --confirm
```

### Important note about Turbopack
The project cannot be built with Turbopack in the current sandboxed environment because Turbopack spawns a subprocess, which is blocked. The `vercel.json` file sets `NEXT_DISABLE_TURBOPACK=1` to force the classic Next.js builder both locally and in Vercel.

## Vercel URLs (Live Deployments)
- https://oustians-v2-antigravity-nfnb5v3vb‑ahmedfayed612‑wqs‑projects.vercel.app
- https://oustians-v2-antigravity-nrhbawi80‑ahmedfayed612‑wqs‑projects.vercel.app

Both URLs point to the same latest code and should render the landing page, allow language switching, and enforce authentication middleware.

## Project Structure (relevant parts)
- `app/` – Next.js 16 app router with pages, layout, globals.
- `messages/` – `en.json` and `ar.json` hold UI strings.
- `lib/supabase/` – Supabase client helpers (`admin.ts`, `client.ts`, `server.ts`).
- `middleware.ts` – Auth session refresh and protection.
- `vercel.json` – Sets `NEXT_DISABLE_TURBOPACK=1`.
- `AGENTS.md` – Engineering rules for the repository.

## Next Steps / Things You Might Want to Do
- Verify the live site works in a browser (language switch, login flow).
- Run `npm run lint` to ensure no lint warnings.
- If you prefer using the new `proxy.ts` instead of `middleware.ts`, run the Next.js codemod:
  ```bash
  npx @next/codemod@canary middleware-to-proxy .
  ```
  and update the code accordingly.

Feel free to open an issue or submit a PR for any improvements or bug fixes.
