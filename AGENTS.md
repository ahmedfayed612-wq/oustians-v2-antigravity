# Oustians V2 — Repository Engineering Rules

## Scope & Architecture
- **Current Phase:** Phase 1 — Identity, Authentication, Trust & Administration.
- Do not build Phase 2+ features (feed, posts, comments, reactions, messaging, full connections, events, notification center, gamification, streaks).
- Preserve all security boundaries: server-side verification, PostgreSQL Row Level Security (RLS), private storage buckets, and append-only audit logging.

## Next.js & Supabase Conventions
- Use `src/proxy.ts` (Next.js 16 `proxy` convention) for session cookie refresh and route protection.
- Always use `@supabase/ssr` with `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY` (falling back to `NEXT_PUBLIC_SUPABASE_ANON_KEY`).
- Never use `getSession()` for server-side authorization; use `supabase.auth.getUser()` (or `getClaims()` for lightweight session checks) and verify database status server-side.
- `SUPABASE_SERVICE_ROLE_KEY` must exist **only** in server-only modules (`src/lib/supabase/admin.ts`, `scripts/`). Never import server admin modules in Client Components.
- Never trust client-supplied `status`, `role`, `badge_type`, or `admin_memberships`.

## Design & Localization
- Bilingual first-class support: English (`en`, LTR) and Arabic (`ar`, RTL).
- Never hardcode user-facing strings; keep all copy in `messages/en.json` and `messages/ar.json`.
- Use CSS logical properties (`ms-*`, `me-*`, `ps-*`, `pe-*`, `start-*`, `end-*`, `text-start`, `text-end`) so RTL layouts mirror cleanly.
- Use centralized Oustians design tokens in `src/app/globals.css`. Gold (`#BFA02F` light / `#D2B54A` dark) is reserved for official/verified trust indicators, never ordinary CTA buttons.
- Do not assign per-faculty color themes.

## Database & Migrations
- Every schema change must be captured in `supabase/migrations/` and tracked via Supabase migrations.
- Regenerate `src/types/database.ts` directly from the Supabase schema after schema changes; never hand-edit generated database types.
- Every exposed table in `public` must have RLS enabled and explicit least-privilege policies.
- All `SECURITY DEFINER` functions must reside in non-exposed schemas (or have restricted `EXECUTE` grants + `SET search_path = ''` / `'pg_catalog, public'`).
