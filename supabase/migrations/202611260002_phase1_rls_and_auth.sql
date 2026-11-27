-- ============================================================================
-- Oustians V2 — Phase 1: Identity, Authentication, Trust & Administration
-- Migration 0002: Authorization Helpers, Column Guards, and Row-Level Security
-- ============================================================================

-- 1. Database Authorization Contract (private app_auth schema)
CREATE OR REPLACE FUNCTION app_auth.is_authenticated_user()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT (SELECT auth.uid()) IS NOT NULL;
$$;

CREATE OR REPLACE FUNCTION app_auth.is_authorized_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.admin_memberships am
    WHERE am.user_id = (SELECT auth.uid())
      AND am.is_active = true
      AND am.revoked_at IS NULL
  );
$$;

CREATE OR REPLACE FUNCTION app_auth.is_super_admin()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.admin_memberships am
    WHERE am.user_id = (SELECT auth.uid())
      AND am.admin_role = 'super_admin'
      AND am.is_active = true
      AND am.revoked_at IS NULL
  );
$$;

CREATE OR REPLACE FUNCTION app_auth.is_badge_manager()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.admin_memberships am
    WHERE am.user_id = (SELECT auth.uid())
      AND am.admin_role IN ('super_admin', 'badge_manager')
      AND am.is_active = true
      AND am.revoked_at IS NULL
  );
$$;

CREATE OR REPLACE FUNCTION app_auth.is_approved_campus_member()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.profiles p
    WHERE p.id = (SELECT auth.uid())
      AND p.status = 'approved'
      AND p.email_verified = true
      AND p.onboarding_completed = true
      AND p.deletion_status <> 'completed'
      AND (
        EXISTS (
          SELECT 1
          FROM public.invite_redemptions ir
          WHERE ir.user_id = p.id
            AND ir.status = 'redeemed'
        )
        OR EXISTS (
          SELECT 1
          FROM public.admin_memberships am
          WHERE am.user_id = p.id
            AND am.is_active = true
            AND am.revoked_at IS NULL
        )
      )
  );
$$;

REVOKE ALL ON FUNCTION app_auth.is_authenticated_user() FROM PUBLIC;
REVOKE ALL ON FUNCTION app_auth.is_authorized_admin() FROM PUBLIC;
REVOKE ALL ON FUNCTION app_auth.is_super_admin() FROM PUBLIC;
REVOKE ALL ON FUNCTION app_auth.is_badge_manager() FROM PUBLIC;
REVOKE ALL ON FUNCTION app_auth.is_approved_campus_member() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION app_auth.is_authenticated_user() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_auth.is_authorized_admin() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_auth.is_super_admin() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_auth.is_badge_manager() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION app_auth.is_approved_campus_member() TO authenticated, service_role;

-- 2. Sensitive Profile Column Guard Trigger
CREATE OR REPLACE FUNCTION app_internal.guard_profile_sensitive_columns()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
  v_jwt_role text := coalesce(current_setting('request.jwt.claim.role', true), '');
BEGIN
  -- Trusted backend roles (postgres SECURITY DEFINER RPCs and service_role) bypass user column guard
  IF current_user IN ('postgres', 'supabase_admin') OR v_jwt_role = 'service_role' THEN
    RETURN NEW;
  END IF;

  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.campus_id IS DISTINCT FROM OLD.campus_id
     OR NEW.status IS DISTINCT FROM OLD.status
     OR NEW.role IS DISTINCT FROM OLD.role
     OR NEW.email_verified IS DISTINCT FROM OLD.email_verified
     OR NEW.rejection_reason IS DISTINCT FROM OLD.rejection_reason
     OR NEW.suspension_reason IS DISTINCT FROM OLD.suspension_reason
     OR NEW.resubmission_used IS DISTINCT FROM OLD.resubmission_used
     OR NEW.resubmitted_at IS DISTINCT FROM OLD.resubmitted_at
     OR NEW.onboarding_completed IS DISTINCT FROM OLD.onboarding_completed
     OR NEW.onboarding_completed_at IS DISTINCT FROM OLD.onboarding_completed_at
     OR NEW.data_export_requested_at IS DISTINCT FROM OLD.data_export_requested_at
     OR NEW.deletion_requested_at IS DISTINCT FROM OLD.deletion_requested_at
     OR NEW.deletion_status IS DISTINCT FROM OLD.deletion_status
     OR NEW.deletion_reason IS DISTINCT FROM OLD.deletion_reason
  THEN
    RAISE EXCEPTION 'Unauthorized modification of server-controlled profile fields'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_profiles_guard_sensitive_columns
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION app_internal.guard_profile_sensitive_columns();

-- 3. Enable RLS on all tables
ALTER TABLE public.campuses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.campus_faculties ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invite_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.invite_redemptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.approval_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.role_badges ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.admin_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE app_internal.rate_limit_buckets ENABLE ROW LEVEL SECURITY;

-- 4. Explicit Table Privilege Hardening
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.profiles FROM anon, authenticated;
GRANT SELECT ON public.profiles TO authenticated;
GRANT UPDATE (
  display_name,
  username,
  faculty_id,
  graduation_year,
  preferred_language,
  bio,
  avatar_path,
  cover_path,
  is_public,
  hide_bio,
  hide_faculty,
  hide_graduation_year
) ON public.profiles TO authenticated;

REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.invite_redemptions FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.approval_events FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.audit_log FROM PUBLIC, anon, authenticated;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.admin_memberships FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.role_badges FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.invite_codes FROM anon, authenticated;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.connections FROM anon, authenticated;

-- 5. Least-Privilege RLS Policies (single permissive policy per role/action, wrapped auth.uid())

-- campuses
CREATE POLICY "campuses_select_active_or_admin"
  ON public.campuses FOR SELECT
  TO anon, authenticated
  USING (is_active = true OR app_auth.is_authorized_admin());

CREATE POLICY "campuses_insert_super_admin"
  ON public.campuses FOR INSERT
  TO authenticated
  WITH CHECK (app_auth.is_super_admin());

CREATE POLICY "campuses_update_super_admin"
  ON public.campuses FOR UPDATE
  TO authenticated
  USING (app_auth.is_super_admin())
  WITH CHECK (app_auth.is_super_admin());

-- campus_faculties
CREATE POLICY "faculties_select_active_or_admin"
  ON public.campus_faculties FOR SELECT
  TO anon, authenticated
  USING (is_active = true OR app_auth.is_authorized_admin());

CREATE POLICY "faculties_insert_admin"
  ON public.campus_faculties FOR INSERT
  TO authenticated
  WITH CHECK (app_auth.is_authorized_admin());

CREATE POLICY "faculties_update_admin"
  ON public.campus_faculties FOR UPDATE
  TO authenticated
  USING (app_auth.is_authorized_admin())
  WITH CHECK (app_auth.is_authorized_admin());

-- profiles (direct SELECT restricted to owner or admin; peer profile reads use masked RPCs)
CREATE POLICY "profiles_select_self_or_admin"
  ON public.profiles FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = id OR app_auth.is_authorized_admin());

CREATE POLICY "profiles_update_self"
  ON public.profiles FOR UPDATE
  TO authenticated
  USING ((SELECT auth.uid()) = id)
  WITH CHECK ((SELECT auth.uid()) = id);

-- invite_codes (admins only via RPC or SELECT)
CREATE POLICY "invite_codes_select_admin"
  ON public.invite_codes FOR SELECT
  TO authenticated
  USING (app_auth.is_authorized_admin());

-- invite_redemptions (self or admin SELECT only; mutations via server RPCs)
CREATE POLICY "invite_redemptions_select_self_or_admin"
  ON public.invite_redemptions FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = user_id OR app_auth.is_authorized_admin());

-- approval_events (self or admin SELECT only)
CREATE POLICY "approval_events_select_self_or_admin"
  ON public.approval_events FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = profile_id OR app_auth.is_authorized_admin());

-- role_badges (owner, admin, or approved campus members for verified non-revoked badges)
CREATE POLICY "role_badges_select_scoped"
  ON public.role_badges FOR SELECT
  TO authenticated
  USING (
    (SELECT auth.uid()) = profile_id
    OR app_auth.is_authorized_admin()
    OR (
      app_auth.is_approved_campus_member()
      AND is_verified = true
      AND revoked_at IS NULL
    )
  );

-- admin_memberships (self or admin SELECT only)
CREATE POLICY "admin_memberships_select_self_or_admin"
  ON public.admin_memberships FOR SELECT
  TO authenticated
  USING ((SELECT auth.uid()) = user_id OR app_auth.is_authorized_admin());

-- audit_log (admins SELECT only; append-only via RPC/service_role)
CREATE POLICY "audit_log_select_admin"
  ON public.audit_log FOR SELECT
  TO authenticated
  USING (app_auth.is_authorized_admin());

-- connections (minimal Phase 2 placeholder: approved members can only view their own links)
CREATE POLICY "connections_select_participants"
  ON public.connections FOR SELECT
  TO authenticated
  USING (
    app_auth.is_approved_campus_member()
    AND ((SELECT auth.uid()) = requester_id OR (SELECT auth.uid()) = addressee_id)
  );
