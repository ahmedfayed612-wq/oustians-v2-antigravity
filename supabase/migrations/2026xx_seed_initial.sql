-- supabase/migrations/2026xx_seed_initial.sql
-- Seed data for Phase 1
INSERT INTO public.campuses (id, name_en, name_ar, slug, allowed_email_domains, is_active)
VALUES (
  gen_random_uuid(),
  'Obour University',
  'جامعة العبور',
  'obour-university',
  ARRAY['obour.edu.eg'],
  true
);

-- Optional: a super‑admin user can be bootstrapped via the script `scripts/bootstrap-super-admin.ts`
-- (the script reads OUSTIANS_BOOTSTRAP_ALLOWED and OUSTIANS_INITIAL_SUPER_ADMIN_ID from .env)
