# Oustians V2 — Architectural Decisions Record

## ADR-001: Fresh Repository & Isolated Development Supabase Project
- **Date:** 2026-11-26
- **Context:** The local workspace `/Users/hassan/Desktop/Oustains v2 (anti gravity)` started empty. An earlier project (`hhnvzyjyqyesyhhciqbv`) existed with un-tracked tables and permissive RLS policies.
- **Decision:** Initialize a clean local Git repository (`oustians-v2-antigravity`) and provision a dedicated Supabase development project (`abejlybtmyxykoofezwy`, `Oustians V2 Antigravity`, `eu-central-1`, Postgres 17) so all schema changes are versioned in `supabase/migrations/` from zero.
- **Consequences:** Clean migration history, zero contamination from legacy un-migrated tables, and reproducible pgTAP security tests.

## ADR-002: Next.js 16 `proxy.ts` + Cookie-Driven `next-intl` (No URL Locale Prefix)
- **Date:** 2026-11-26
- **Context:** Oustians needs clean canonical URLs (`/auth/login`, `/onboarding`, `/pending`, `/campus`, `/admin`) alongside instant EN/AR switching and SSR RTL rendering (`dir="rtl"` / `dir="ltr"`).
- **Decision:** Use `next-intl` configured via `src/i18n/request.ts` reading a validated `NEXT_LOCALE` cookie (falling back to `Accept-Language` or `en`), combined with Next.js 16 `src/proxy.ts` to refresh Supabase SSR auth cookies and route users by verified auth & lifecycle state.
- **Consequences:** URLs remain clean and bookmarkable across languages, and HTML `lang` + `dir` are rendered accurately on the server without layout flicker.

## ADR-003: Atomic Expiring Invite Reservations & Plaintext-Once Hash Storage
- **Date:** 2026-11-26
- **Context:** Supabase Auth (`auth.users`) and PostgreSQL (`public.*`) cannot share a single distributed transaction during registration. Naive increment-after-signup fails under concurrency or leaks capacity on abandoned signups.
- **Decision:** Store invitation codes as SHA-256 hashes (`code_hash`) plus a non-secret display prefix (`code_prefix`) and optional metadata label. Plaintext codes are returned **only once** at admin generation time. Redemption uses a PostgreSQL transactional RPC (`reserve_invite_code` / `complete_invite_redemption`) with `SELECT ... FOR UPDATE` row locking and a 15-minute expiring reservation (`reserved` -> `redeemed` / `expired` / `released`) so concurrent requests cannot oversubscribe `max_uses` and failed auth signups release capacity immediately.
- **Consequences:** Plaintext invite secrets are never persisted in the database, logs, or URLs, and last-slot race conditions are impossible.

## ADR-004: Privacy Column Protection via Restricted View & Server Projection
- **Date:** 2026-11-26
- **Context:** PostgreSQL RLS governs row visibility, not column-level field hiding (`hide_bio`, `hide_faculty`, `hide_graduation_year`, `is_public`). Returning raw `profiles` rows via PostgREST to other users would leak hidden fields in API payloads.
- **Decision:** Restrict direct `SELECT` on `public.profiles` to the profile owner (`auth.uid() = id`) and authorized admins. Expose approved member directory / profile reads through a `SECURITY DEFINER` RPC / masked projection (`get_member_profile`, `list_campus_directory`) that enforces caller `approved` status and nulls out `bio`, `faculty_id`, or `graduation_year` whenever hidden or private. Also scaffold a minimal `public.connections` table (`pending`/`accepted` schema only, no Phase 2 endpoints/UI) so future connection-restricted privacy plugs in cleanly without falsely claiming it is active in Phase 1.
- **Consequences:** Direct Supabase REST API queries by another user cannot inspect hidden fields or non-approved profiles.

## ADR-005: Separate `admin_memberships` & Security-Definer Auth Helpers
- **Date:** 2026-11-26
- **Context:** `profiles.role` (`student`, `faculty`, `staff`, `admin`) represents institutional identity, not system privilege.
- **Decision:** System administration privileges are governed solely by `public.admin_memberships` (`super_admin`, `moderator`, `badge_manager`). Database authorization helpers (`is_authenticated_user`, `is_approved_campus_member`, `is_authorized_admin`, `is_badge_manager`) live in a private `app_auth` schema (or restricted `SECURITY DEFINER` functions with `SET search_path = ''` and `REVOKE ALL FROM PUBLIC`) to eliminate RLS recursion and privilege escalation.

## ADR-006: Compromised Password Policy on Supabase Free Tier
- **Date:** 2026-11-26
- **Context:** Supabase Auth's built-in HaveIBeenPwned leaked-password check requires the Pro plan or above; the current development organization is on the Free tier.
- **Decision:** Enforce a strict 10-character minimum password policy with character diversity and a curated common-password blocklist in Zod + server registration validation, while explicitly documenting that Supabase Auth's HIBP integration should be enabled when upgrading to Pro for production.
