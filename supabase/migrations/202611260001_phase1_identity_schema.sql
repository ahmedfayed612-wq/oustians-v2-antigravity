-- ============================================================================
-- Oustians V2 — Phase 1: Identity, Authentication, Trust & Administration
-- Migration 0001: Core Schemas, Tables, Constraints, Indexes, and Triggers
-- ============================================================================

-- Extensions
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS pgtap WITH SCHEMA extensions;

-- Private internal schemas (NOT exposed via PostgREST Data API)
CREATE SCHEMA IF NOT EXISTS app_auth;
CREATE SCHEMA IF NOT EXISTS app_internal;

REVOKE ALL ON SCHEMA app_auth FROM PUBLIC;
REVOKE ALL ON SCHEMA app_internal FROM PUBLIC;
GRANT USAGE ON SCHEMA app_auth TO authenticated, service_role;
GRANT USAGE ON SCHEMA app_internal TO service_role;

-- Generic updated_at trigger helper
CREATE OR REPLACE FUNCTION app_internal.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

-- 1. Campuses
CREATE TABLE public.campuses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name_en text NOT NULL CHECK (char_length(trim(name_en)) BETWEEN 2 AND 120),
  name_ar text NOT NULL CHECK (char_length(trim(name_ar)) BETWEEN 2 AND 120),
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9-]+$'),
  allowed_email_domains text[] NOT NULL DEFAULT '{}'::text[],
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TRIGGER trg_campuses_updated_at
  BEFORE UPDATE ON public.campuses
  FOR EACH ROW EXECUTE FUNCTION app_internal.set_updated_at();

-- 2. Campus Faculties
CREATE TABLE public.campus_faculties (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campus_id uuid NOT NULL REFERENCES public.campuses(id) ON DELETE CASCADE,
  name_en text NOT NULL CHECK (char_length(trim(name_en)) BETWEEN 2 AND 120),
  name_ar text NOT NULL CHECK (char_length(trim(name_ar)) BETWEEN 2 AND 120),
  slug text NOT NULL CHECK (slug ~ '^[a-z0-9-]+$'),
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (campus_id, slug)
);

CREATE INDEX idx_campus_faculties_campus_id ON public.campus_faculties (campus_id);

CREATE TRIGGER trg_campus_faculties_updated_at
  BEFORE UPDATE ON public.campus_faculties
  FOR EACH ROW EXECUTE FUNCTION app_internal.set_updated_at();

-- 3. Profiles
CREATE TABLE public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  campus_id uuid NOT NULL REFERENCES public.campuses(id) ON DELETE RESTRICT,
  faculty_id uuid REFERENCES public.campus_faculties(id) ON DELETE SET NULL,
  display_name text CHECK (display_name IS NULL OR char_length(trim(display_name)) BETWEEN 2 AND 80),
  username text CHECK (
    username IS NULL
    OR (username = lower(username) AND username ~ '^[a-z0-9_]{3,20}$')
  ),
  graduation_year smallint CHECK (
    graduation_year IS NULL OR (graduation_year >= 1980 AND graduation_year <= 2050)
  ),
  preferred_language text NOT NULL DEFAULT 'en' CHECK (preferred_language IN ('en', 'ar')),
  bio text CHECK (bio IS NULL OR char_length(bio) <= 500),
  avatar_path text,
  cover_path text,
  is_public boolean NOT NULL DEFAULT true,
  hide_bio boolean NOT NULL DEFAULT false,
  hide_faculty boolean NOT NULL DEFAULT false,
  hide_graduation_year boolean NOT NULL DEFAULT false,
  onboarding_completed boolean NOT NULL DEFAULT false,
  onboarding_completed_at timestamptz,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'suspended')),
  role text NOT NULL DEFAULT 'student' CHECK (role IN ('student', 'faculty', 'staff', 'admin')),
  email_verified boolean NOT NULL DEFAULT false,
  rejection_reason text,
  suspension_reason text,
  resubmission_used boolean NOT NULL DEFAULT false,
  resubmitted_at timestamptz,
  data_export_requested_at timestamptz,
  deletion_requested_at timestamptz,
  deletion_status text NOT NULL DEFAULT 'none' CHECK (
    deletion_status IN ('none', 'requested', 'scheduled', 'completed', 'cancelled')
  ),
  deletion_reason text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_profiles_username_lower
  ON public.profiles (lower(username))
  WHERE username IS NOT NULL;

CREATE INDEX idx_profiles_campus_status ON public.profiles (campus_id, status, created_at DESC);
CREATE INDEX idx_profiles_faculty_id ON public.profiles (faculty_id);

CREATE TRIGGER trg_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION app_internal.set_updated_at();

-- 4. Invite Codes (plaintext code is NEVER stored; only SHA-256 hash + display prefix)
CREATE TABLE public.invite_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campus_id uuid NOT NULL REFERENCES public.campuses(id) ON DELETE CASCADE,
  code_hash text NOT NULL UNIQUE CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  code_prefix text NOT NULL CHECK (char_length(code_prefix) BETWEEN 4 AND 24),
  label text CHECK (label IS NULL OR char_length(label) <= 120),
  max_uses integer NOT NULL DEFAULT 1 CHECK (max_uses > 0 AND max_uses <= 10000),
  used_count integer NOT NULL DEFAULT 0 CHECK (used_count >= 0),
  reserved_count integer NOT NULL DEFAULT 0 CHECK (reserved_count >= 0),
  expires_at timestamptz,
  is_active boolean NOT NULL DEFAULT true,
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  deactivated_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  deactivated_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT chk_invite_capacity CHECK (used_count + reserved_count <= max_uses)
);

CREATE INDEX idx_invite_codes_campus_active ON public.invite_codes (campus_id, is_active, created_at DESC);
CREATE INDEX idx_invite_codes_created_by ON public.invite_codes (created_by);
CREATE INDEX idx_invite_codes_deactivated_by ON public.invite_codes (deactivated_by);

CREATE TRIGGER trg_invite_codes_updated_at
  BEFORE UPDATE ON public.invite_codes
  FOR EACH ROW EXECUTE FUNCTION app_internal.set_updated_at();

-- 5. Invite Redemptions (supports atomic expiring reservations + finalized redemptions)
CREATE TABLE public.invite_redemptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campus_id uuid NOT NULL REFERENCES public.campuses(id) ON DELETE CASCADE,
  invite_code_id uuid NOT NULL REFERENCES public.invite_codes(id) ON DELETE RESTRICT,
  user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  reservation_token uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  status text NOT NULL DEFAULT 'reserved' CHECK (status IN ('reserved', 'redeemed', 'released', 'expired')),
  reserved_at timestamptz NOT NULL DEFAULT now(),
  reservation_expires_at timestamptz NOT NULL DEFAULT (now() + interval '15 minutes'),
  redeemed_at timestamptz,
  released_at timestamptz,
  ip_hash text,
  user_agent_summary text CHECK (user_agent_summary IS NULL OR char_length(user_agent_summary) <= 200)
);

CREATE UNIQUE INDEX idx_invite_redemptions_code_user_active
  ON public.invite_redemptions (invite_code_id, user_id)
  WHERE user_id IS NOT NULL AND status IN ('reserved', 'redeemed');

CREATE UNIQUE INDEX idx_invite_redemptions_user_redeemed
  ON public.invite_redemptions (user_id)
  WHERE user_id IS NOT NULL AND status = 'redeemed';

CREATE INDEX idx_invite_redemptions_code ON public.invite_redemptions (invite_code_id, status);
CREATE INDEX idx_invite_redemptions_user ON public.invite_redemptions (user_id);
CREATE INDEX idx_invite_redemptions_campus ON public.invite_redemptions (campus_id);
CREATE INDEX idx_invite_redemptions_expires
  ON public.invite_redemptions (reservation_expires_at)
  WHERE status = 'reserved';

-- 6. Approval Events (append-only lifecycle history)
CREATE TABLE public.approval_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campus_id uuid NOT NULL REFERENCES public.campuses(id) ON DELETE CASCADE,
  profile_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  actor_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  action text NOT NULL CHECK (action IN ('approve', 'reject', 'suspend', 'restore', 'resubmit')),
  previous_status text NOT NULL CHECK (previous_status IN ('pending', 'approved', 'rejected', 'suspended')),
  new_status text NOT NULL CHECK (new_status IN ('pending', 'approved', 'rejected', 'suspended')),
  reason text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_approval_events_profile ON public.approval_events (profile_id, created_at DESC);
CREATE INDEX idx_approval_events_actor ON public.approval_events (actor_id);
CREATE INDEX idx_approval_events_campus ON public.approval_events (campus_id, created_at DESC);

-- 7. Role Badges
CREATE TABLE public.role_badges (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campus_id uuid NOT NULL REFERENCES public.campuses(id) ON DELETE CASCADE,
  profile_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  badge_type text NOT NULL CHECK (
    badge_type IN (
      'teaching_staff',
      'working_staff',
      'dean',
      'verified_organizer',
      'campus_ambassador',
      'faculty_representative'
    )
  ),
  badge_label_en text CHECK (badge_label_en IS NULL OR char_length(badge_label_en) <= 80),
  badge_label_ar text CHECK (badge_label_ar IS NULL OR char_length(badge_label_ar) <= 80),
  is_verified boolean NOT NULL DEFAULT true,
  verified_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  verified_at timestamptz,
  revoked_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  revoked_at timestamptz,
  revoke_reason text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX idx_role_badges_active_unique
  ON public.role_badges (profile_id, badge_type)
  WHERE revoked_at IS NULL;

CREATE INDEX idx_role_badges_profile ON public.role_badges (profile_id, created_at DESC);
CREATE INDEX idx_role_badges_campus ON public.role_badges (campus_id);
CREATE INDEX idx_role_badges_verified_by ON public.role_badges (verified_by);
CREATE INDEX idx_role_badges_revoked_by ON public.role_badges (revoked_by);

-- 8. Admin Memberships (independently governs system administrative privileges)
CREATE TABLE public.admin_memberships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campus_id uuid NOT NULL REFERENCES public.campuses(id) ON DELETE CASCADE,
  user_id uuid NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
  admin_role text NOT NULL DEFAULT 'moderator' CHECK (
    admin_role IN ('super_admin', 'moderator', 'badge_manager')
  ),
  is_active boolean NOT NULL DEFAULT true,
  granted_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  granted_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

CREATE INDEX idx_admin_memberships_campus ON public.admin_memberships (campus_id);
CREATE INDEX idx_admin_memberships_granted_by ON public.admin_memberships (granted_by);

-- 9. Audit Log (strictly append-only)
CREATE TABLE public.audit_log (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campus_id uuid REFERENCES public.campuses(id) ON DELETE SET NULL,
  actor_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  action text NOT NULL CHECK (char_length(trim(action)) BETWEEN 2 AND 100),
  target_type text NOT NULL CHECK (char_length(trim(target_type)) BETWEEN 2 AND 60),
  target_id uuid,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_log_campus_created ON public.audit_log (campus_id, created_at DESC);
CREATE INDEX idx_audit_log_actor ON public.audit_log (actor_id, created_at DESC);
CREATE INDEX idx_audit_log_target ON public.audit_log (target_type, target_id);

-- 10. Minimal Phase 2 Connections Interface Table (schema & RLS only; no Phase 2 endpoints/UI)
CREATE TABLE public.connections (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campus_id uuid NOT NULL REFERENCES public.campuses(id) ON DELETE CASCADE,
  requester_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  addressee_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'declined', 'blocked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT chk_connections_distinct_users CHECK (requester_id <> addressee_id)
);

CREATE UNIQUE INDEX idx_connections_pair_unique
  ON public.connections (least(requester_id, addressee_id), greatest(requester_id, addressee_id));

CREATE INDEX idx_connections_requester ON public.connections (requester_id, status);
CREATE INDEX idx_connections_addressee ON public.connections (addressee_id, status);
CREATE INDEX idx_connections_campus ON public.connections (campus_id);

CREATE TRIGGER trg_connections_updated_at
  BEFORE UPDATE ON public.connections
  FOR EACH ROW EXECUTE FUNCTION app_internal.set_updated_at();

-- 11. Internal Rate Limiting Buckets (private schema, server-only)
CREATE TABLE app_internal.rate_limit_buckets (
  key text PRIMARY KEY,
  hits integer NOT NULL DEFAULT 0 CHECK (hits >= 0),
  window_start timestamptz NOT NULL DEFAULT now(),
  window_seconds integer NOT NULL CHECK (window_seconds > 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- 12. Immutability Trigger for audit_log and approval_events
CREATE OR REPLACE FUNCTION app_internal.prevent_append_only_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  RAISE EXCEPTION 'Table %.% is append-only; UPDATE and DELETE are forbidden', TG_TABLE_SCHEMA, TG_TABLE_NAME
    USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_audit_log_immutable
  BEFORE UPDATE OR DELETE ON public.audit_log
  FOR EACH ROW EXECUTE FUNCTION app_internal.prevent_append_only_mutation();

CREATE TRIGGER trg_approval_events_immutable
  BEFORE UPDATE OR DELETE ON public.approval_events
  FOR EACH ROW EXECUTE FUNCTION app_internal.prevent_append_only_mutation();

-- 13. Sync email_verified from auth.users -> public.profiles
CREATE OR REPLACE FUNCTION app_internal.sync_email_verified()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  IF NEW.email_confirmed_at IS NOT NULL AND (OLD.email_confirmed_at IS NULL OR OLD.email_confirmed_at IS DISTINCT FROM NEW.email_confirmed_at) THEN
    UPDATE public.profiles
    SET email_verified = true,
        updated_at = now()
    WHERE id = NEW.id AND email_verified = false;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_auth_users_email_verified
  AFTER UPDATE OF email_confirmed_at ON auth.users
  FOR EACH ROW EXECUTE FUNCTION app_internal.sync_email_verified();
