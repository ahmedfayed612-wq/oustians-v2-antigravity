-- ============================================================================
-- Oustians V2 — Phase 1: Identity, Authentication, Trust & Administration
-- Migration 0003: Atomic Invite Engine, Privacy-Masked Directory, Lifecycle & Admin RPCs
-- ============================================================================

-- 1. Rate limiting RPC (server-only via service_role)
CREATE OR REPLACE FUNCTION app_internal.check_rate_limit(
  p_key text,
  p_limit integer,
  p_window_seconds integer
)
RETURNS TABLE (
  allowed boolean,
  remaining integer,
  reset_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_now timestamptz := now();
  v_bucket app_internal.rate_limit_buckets%ROWTYPE;
BEGIN
  IF p_limit <= 0 OR p_window_seconds <= 0 THEN
    RAISE EXCEPTION 'Invalid rate limit parameters';
  END IF;

  INSERT INTO app_internal.rate_limit_buckets (key, hits, window_start, window_seconds, updated_at)
  VALUES (p_key, 1, v_now, p_window_seconds, v_now)
  ON CONFLICT (key) DO UPDATE
  SET hits = CASE
        WHEN app_internal.rate_limit_buckets.window_start + make_interval(secs => app_internal.rate_limit_buckets.window_seconds) <= v_now
        THEN 1
        ELSE app_internal.rate_limit_buckets.hits + 1
      END,
      window_start = CASE
        WHEN app_internal.rate_limit_buckets.window_start + make_interval(secs => app_internal.rate_limit_buckets.window_seconds) <= v_now
        THEN v_now
        ELSE app_internal.rate_limit_buckets.window_start
      END,
      window_seconds = p_window_seconds,
      updated_at = v_now
  RETURNING * INTO v_bucket;

  allowed := v_bucket.hits <= p_limit;
  remaining := GREATEST(0, p_limit - v_bucket.hits);
  reset_at := v_bucket.window_start + make_interval(secs => v_bucket.window_seconds);
  RETURN NEXT;
END;
$$;

-- 2. Atomic Expiring Invite Reservation & Redemption (server-only via service_role)
CREATE OR REPLACE FUNCTION app_internal.release_expired_invite_reservations(p_invite_code_id uuid DEFAULT NULL)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_released_count integer := 0;
  v_rec record;
BEGIN
  FOR v_rec IN
    SELECT ir.id, ir.invite_code_id
    FROM public.invite_redemptions ir
    WHERE ir.status = 'reserved'
      AND ir.reservation_expires_at <= now()
      AND (p_invite_code_id IS NULL OR ir.invite_code_id = p_invite_code_id)
    FOR UPDATE SKIP LOCKED
  LOOP
    UPDATE public.invite_redemptions
    SET status = 'expired',
        released_at = now()
    WHERE id = v_rec.id;

    UPDATE public.invite_codes
    SET reserved_count = GREATEST(0, reserved_count - 1)
    WHERE id = v_rec.invite_code_id;

    v_released_count := v_released_count + 1;
  END LOOP;

  RETURN v_released_count;
END;
$$;

CREATE OR REPLACE FUNCTION app_internal.reserve_invite_code(
  p_code_hash text,
  p_ip_hash text DEFAULT NULL,
  p_user_agent text DEFAULT NULL
)
RETURNS TABLE (
  ok boolean,
  error_code text,
  reservation_token uuid,
  invite_code_id uuid,
  campus_id uuid
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_invite public.invite_codes%ROWTYPE;
  v_token uuid;
BEGIN
  SELECT * INTO v_invite
  FROM public.invite_codes ic
  WHERE ic.code_hash = p_code_hash
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN QUERY SELECT false, 'invite_invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;

  -- Reclaim any expired reservations for this code atomically inside the lock
  PERFORM app_internal.release_expired_invite_reservations(v_invite.id);

  -- Refresh row after releasing expired reservations
  SELECT * INTO v_invite
  FROM public.invite_codes ic
  WHERE ic.id = v_invite.id
  FOR UPDATE;

  IF NOT v_invite.is_active THEN
    RETURN QUERY SELECT false, 'invite_inactive'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;

  IF v_invite.expires_at IS NOT NULL AND v_invite.expires_at <= now() THEN
    RETURN QUERY SELECT false, 'invite_expired'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;

  IF (v_invite.used_count + v_invite.reserved_count) >= v_invite.max_uses THEN
    RETURN QUERY SELECT false, 'invite_exhausted'::text, NULL::uuid, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;

  UPDATE public.invite_codes
  SET reserved_count = reserved_count + 1
  WHERE id = v_invite.id;

  INSERT INTO public.invite_redemptions (
    campus_id,
    invite_code_id,
    status,
    reservation_expires_at,
    ip_hash,
    user_agent_summary
  )
  VALUES (
    v_invite.campus_id,
    v_invite.id,
    'reserved',
    now() + interval '15 minutes',
    p_ip_hash,
    left(p_user_agent, 200)
  )
  RETURNING invite_redemptions.reservation_token INTO v_token;

  RETURN QUERY SELECT true, NULL::text, v_token, v_invite.id, v_invite.campus_id;
END;
$$;

CREATE OR REPLACE FUNCTION app_internal.finalize_invite_redemption(
  p_reservation_token uuid,
  p_user_id uuid
)
RETURNS TABLE (
  ok boolean,
  error_code text,
  invite_code_id uuid,
  campus_id uuid
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_redemption public.invite_redemptions%ROWTYPE;
BEGIN
  SELECT * INTO v_redemption
  FROM public.invite_redemptions ir
  WHERE ir.reservation_token = p_reservation_token
  FOR UPDATE;

  IF NOT FOUND THEN
    RETURN QUERY SELECT false, 'reservation_not_found'::text, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;

  IF v_redemption.status = 'redeemed' AND v_redemption.user_id = p_user_id THEN
    RETURN QUERY SELECT true, NULL::text, v_redemption.invite_code_id, v_redemption.campus_id;
    RETURN;
  END IF;

  IF v_redemption.status <> 'reserved' THEN
    RETURN QUERY SELECT false, 'reservation_not_active'::text, NULL::uuid, NULL::uuid;
    RETURN;
  END IF;

  -- Lock parent invite_code to move 1 slot from reserved_count -> used_count
  PERFORM 1 FROM public.invite_codes ic WHERE ic.id = v_redemption.invite_code_id FOR UPDATE;

  UPDATE public.invite_redemptions
  SET status = 'redeemed',
      user_id = p_user_id,
      redeemed_at = now()
  WHERE id = v_redemption.id;

  UPDATE public.invite_codes
  SET reserved_count = GREATEST(0, reserved_count - 1),
      used_count = used_count + 1
  WHERE id = v_redemption.invite_code_id;

  RETURN QUERY SELECT true, NULL::text, v_redemption.invite_code_id, v_redemption.campus_id;
END;
$$;

CREATE OR REPLACE FUNCTION app_internal.release_invite_reservation(
  p_reservation_token uuid
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_redemption public.invite_redemptions%ROWTYPE;
BEGIN
  SELECT * INTO v_redemption
  FROM public.invite_redemptions ir
  WHERE ir.reservation_token = p_reservation_token
  FOR UPDATE;

  IF NOT FOUND OR v_redemption.status <> 'reserved' THEN
    RETURN false;
  END IF;

  PERFORM 1 FROM public.invite_codes ic WHERE ic.id = v_redemption.invite_code_id FOR UPDATE;

  UPDATE public.invite_redemptions
  SET status = 'released',
      released_at = now()
  WHERE id = v_redemption.id;

  UPDATE public.invite_codes
  SET reserved_count = GREATEST(0, reserved_count - 1)
  WHERE id = v_redemption.invite_code_id;

  RETURN true;
END;
$$;

-- Helper for server-side registration to create initial profile safely
CREATE OR REPLACE FUNCTION app_internal.create_pending_profile(
  p_user_id uuid,
  p_campus_id uuid,
  p_preferred_language text DEFAULT 'en',
  p_email_verified boolean DEFAULT false
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  INSERT INTO public.profiles (
    id,
    campus_id,
    preferred_language,
    status,
    role,
    email_verified,
    onboarding_completed
  )
  VALUES (
    p_user_id,
    p_campus_id,
    CASE WHEN p_preferred_language = 'ar' THEN 'ar' ELSE 'en' END,
    'pending',
    'student',
    p_email_verified,
    false
  )
  ON CONFLICT (id) DO NOTHING;
END;
$$;

-- Trusted Audit Writer
CREATE OR REPLACE FUNCTION app_internal.write_audit_log(
  p_campus_id uuid,
  p_actor_id uuid,
  p_action text,
  p_target_type text,
  p_target_id uuid,
  p_metadata jsonb DEFAULT '{}'::jsonb
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_id uuid;
BEGIN
  INSERT INTO public.audit_log (campus_id, actor_id, action, target_type, target_id, metadata)
  VALUES (p_campus_id, p_actor_id, p_action, p_target_type, p_target_id, coalesce(p_metadata, '{}'::jsonb))
  RETURNING id INTO v_id;

  RETURN v_id;
END;
$$;

REVOKE ALL ON FUNCTION app_internal.check_rate_limit(text, integer, integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION app_internal.release_expired_invite_reservations(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION app_internal.reserve_invite_code(text, text, text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION app_internal.finalize_invite_redemption(uuid, uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION app_internal.release_invite_reservation(uuid) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION app_internal.create_pending_profile(uuid, uuid, text, boolean) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION app_internal.write_audit_log(uuid, uuid, text, text, uuid, jsonb) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION app_internal.check_rate_limit(text, integer, integer) TO service_role;
GRANT EXECUTE ON FUNCTION app_internal.release_expired_invite_reservations(uuid) TO service_role;
GRANT EXECUTE ON FUNCTION app_internal.reserve_invite_code(text, text, text) TO service_role;
GRANT EXECUTE ON FUNCTION app_internal.finalize_invite_redemption(uuid, uuid) TO service_role;
GRANT EXECUTE ON FUNCTION app_internal.release_invite_reservation(uuid) TO service_role;
GRANT EXECUTE ON FUNCTION app_internal.create_pending_profile(uuid, uuid, text, boolean) TO service_role;
GRANT EXECUTE ON FUNCTION app_internal.write_audit_log(uuid, uuid, text, text, uuid, jsonb) TO service_role;

-- 3. Authenticated User RPCs

-- Username availability check (does not expose profile rows)
CREATE OR REPLACE FUNCTION public.check_username_available(p_username text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_clean text := lower(trim(coalesce(p_username, '')));
  v_uid uuid := (SELECT auth.uid());
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required' USING ERRCODE = '42501';
  END IF;

  IF v_clean !~ '^[a-z0-9_]{3,20}$' THEN
    RETURN false;
  END IF;

  RETURN NOT EXISTS (
    SELECT 1
    FROM public.profiles p
    WHERE lower(p.username) = v_clean
      AND p.id <> v_uid
  );
END;
$$;

-- Complete Onboarding Profile
CREATE OR REPLACE FUNCTION public.complete_onboarding_profile(
  p_display_name text,
  p_username text,
  p_faculty_id uuid,
  p_graduation_year smallint,
  p_preferred_language text,
  p_bio text DEFAULT NULL,
  p_avatar_path text DEFAULT NULL,
  p_cover_path text DEFAULT NULL,
  p_is_public boolean DEFAULT true,
  p_hide_bio boolean DEFAULT false,
  p_hide_faculty boolean DEFAULT false,
  p_hide_graduation_year boolean DEFAULT false
)
RETURNS public.profiles
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_profile public.profiles%ROWTYPE;
  v_clean_username text := lower(trim(coalesce(p_username, '')));
  v_clean_name text := trim(coalesce(p_display_name, ''));
  v_has_invite boolean;
  v_is_verified boolean;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required' USING ERRCODE = '42501';
  END IF;

  -- Check auth.users email_confirmed_at directly for fresh verification
  SELECT (u.email_confirmed_at IS NOT NULL) INTO v_is_verified
  FROM auth.users u
  WHERE u.id = v_uid;

  IF NOT coalesce(v_is_verified, false) THEN
    RAISE EXCEPTION 'Email verification is required before completing onboarding' USING ERRCODE = '42501';
  END IF;

  SELECT (
    EXISTS (
      SELECT 1 FROM public.invite_redemptions ir
      WHERE ir.user_id = v_uid AND ir.status = 'redeemed'
    )
    OR app_auth.is_authorized_admin()
  ) INTO v_has_invite;

  IF NOT v_has_invite THEN
    RAISE EXCEPTION 'A redeemed invitation is required' USING ERRCODE = '42501';
  END IF;

  IF char_length(v_clean_name) < 2 OR char_length(v_clean_name) > 80 THEN
    RAISE EXCEPTION 'Display name must be between 2 and 80 characters' USING ERRCODE = '22023';
  END IF;

  IF v_clean_username !~ '^[a-z0-9_]{3,20}$' THEN
    RAISE EXCEPTION 'Username must be 3-20 lowercase letters, numbers, or underscores' USING ERRCODE = '22023';
  END IF;

  IF p_graduation_year < 1980 OR p_graduation_year > 2050 THEN
    RAISE EXCEPTION 'Invalid graduation year' USING ERRCODE = '22023';
  END IF;

  IF p_preferred_language NOT IN ('en', 'ar') THEN
    RAISE EXCEPTION 'Invalid preferred language' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO v_profile FROM public.profiles WHERE id = v_uid FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Profile not found' USING ERRCODE = 'P0002';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.campus_faculties cf
    WHERE cf.id = p_faculty_id AND cf.campus_id = v_profile.campus_id AND cf.is_active = true
  ) THEN
    RAISE EXCEPTION 'Invalid faculty selection' USING ERRCODE = '22023';
  END IF;

  -- Validate storage paths belong to caller if provided
  IF p_avatar_path IS NOT NULL AND p_avatar_path NOT LIKE (v_uid::text || '/%') THEN
    RAISE EXCEPTION 'Invalid avatar path' USING ERRCODE = '42501';
  END IF;
  IF p_cover_path IS NOT NULL AND p_cover_path NOT LIKE (v_uid::text || '/%') THEN
    RAISE EXCEPTION 'Invalid cover path' USING ERRCODE = '42501';
  END IF;

  UPDATE public.profiles
  SET display_name = v_clean_name,
      username = v_clean_username,
      faculty_id = p_faculty_id,
      graduation_year = p_graduation_year,
      preferred_language = p_preferred_language,
      bio = NULLIF(trim(coalesce(p_bio, '')), ''),
      avatar_path = coalesce(p_avatar_path, avatar_path),
      cover_path = coalesce(p_cover_path, cover_path),
      is_public = coalesce(p_is_public, true),
      hide_bio = coalesce(p_hide_bio, false),
      hide_faculty = coalesce(p_hide_faculty, false),
      hide_graduation_year = coalesce(p_hide_graduation_year, false),
      email_verified = true,
      onboarding_completed = true,
      onboarding_completed_at = coalesce(onboarding_completed_at, now()),
      updated_at = now()
  WHERE id = v_uid
  RETURNING * INTO v_profile;

  RETURN v_profile;
END;
$$;

-- One-time Resubmission for Rejected Accounts
CREATE OR REPLACE FUNCTION public.resubmit_rejected_application(
  p_display_name text,
  p_username text,
  p_faculty_id uuid,
  p_graduation_year smallint,
  p_bio text DEFAULT NULL
)
RETURNS public.profiles
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_profile public.profiles%ROWTYPE;
  v_clean_username text := lower(trim(coalesce(p_username, '')));
  v_clean_name text := trim(coalesce(p_display_name, ''));
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_profile FROM public.profiles WHERE id = v_uid FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Profile not found' USING ERRCODE = 'P0002';
  END IF;

  IF v_profile.status <> 'rejected' THEN
    RAISE EXCEPTION 'Only rejected accounts can resubmit' USING ERRCODE = '42501';
  END IF;

  IF v_profile.resubmission_used THEN
    RAISE EXCEPTION 'Resubmission limit already used' USING ERRCODE = '42501';
  END IF;

  IF char_length(v_clean_name) < 2 OR char_length(v_clean_name) > 80 THEN
    RAISE EXCEPTION 'Display name must be between 2 and 80 characters' USING ERRCODE = '22023';
  END IF;

  IF v_clean_username !~ '^[a-z0-9_]{3,20}$' THEN
    RAISE EXCEPTION 'Invalid username format' USING ERRCODE = '22023';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.campus_faculties cf
    WHERE cf.id = p_faculty_id AND cf.campus_id = v_profile.campus_id AND cf.is_active = true
  ) THEN
    RAISE EXCEPTION 'Invalid faculty selection' USING ERRCODE = '22023';
  END IF;

  UPDATE public.profiles
  SET display_name = v_clean_name,
      username = v_clean_username,
      faculty_id = p_faculty_id,
      graduation_year = p_graduation_year,
      bio = NULLIF(trim(coalesce(p_bio, '')), ''),
      status = 'pending',
      resubmission_used = true,
      resubmitted_at = now(),
      rejection_reason = NULL,
      onboarding_completed = true,
      updated_at = now()
  WHERE id = v_uid
  RETURNING * INTO v_profile;

  INSERT INTO public.approval_events (
    campus_id, profile_id, actor_id, action, previous_status, new_status, reason
  )
  VALUES (
    v_profile.campus_id, v_uid, v_uid, 'resubmit', 'rejected', 'pending', 'Applicant resubmitted corrected profile'
  );

  PERFORM app_internal.write_audit_log(
    v_profile.campus_id, v_uid, 'profile.resubmitted', 'profile', v_uid, '{}'::jsonb
  );

  RETURN v_profile;
END;
$$;

-- Privacy-Masked Member Profile Read (prevents leaking hidden fields via PostgREST)
CREATE OR REPLACE FUNCTION public.get_member_profile(p_username text)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_clean text := lower(trim(coalesce(p_username, '')));
  v_is_admin boolean := app_auth.is_authorized_admin();
  v_is_approved boolean := app_auth.is_approved_campus_member();
  v_profile public.profiles%ROWTYPE;
  v_faculty jsonb := NULL;
  v_badges jsonb := '[]'::jsonb;
  v_is_owner boolean;
BEGIN
  IF v_uid IS NULL OR (NOT v_is_approved AND NOT v_is_admin) THEN
    RETURN NULL;
  END IF;

  SELECT * INTO v_profile
  FROM public.profiles p
  WHERE lower(p.username) = v_clean
  LIMIT 1;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  v_is_owner := (v_profile.id = v_uid);

  -- Non-owners/non-admins can only view approved, public profiles
  IF NOT v_is_owner AND NOT v_is_admin THEN
    IF v_profile.status <> 'approved' OR v_profile.is_public = false OR v_profile.deletion_status = 'completed' THEN
      RETURN NULL;
    END IF;
  END IF;

  IF (v_is_owner OR v_is_admin OR NOT v_profile.hide_faculty) AND v_profile.faculty_id IS NOT NULL THEN
    SELECT jsonb_build_object(
      'id', cf.id,
      'name_en', cf.name_en,
      'name_ar', cf.name_ar,
      'slug', cf.slug
    ) INTO v_faculty
    FROM public.campus_faculties cf
    WHERE cf.id = v_profile.faculty_id;
  END IF;

  SELECT coalesce(jsonb_agg(
    jsonb_build_object(
      'id', rb.id,
      'badge_type', rb.badge_type,
      'badge_label_en', rb.badge_label_en,
      'badge_label_ar', rb.badge_label_ar,
      'verified_at', rb.verified_at
    ) ORDER BY rb.created_at ASC
  ), '[]'::jsonb) INTO v_badges
  FROM public.role_badges rb
  WHERE rb.profile_id = v_profile.id
    AND rb.is_verified = true
    AND rb.revoked_at IS NULL;

  RETURN jsonb_build_object(
    'id', v_profile.id,
    'display_name', v_profile.display_name,
    'username', v_profile.username,
    'role', v_profile.role,
    'status', CASE WHEN v_is_owner OR v_is_admin THEN v_profile.status ELSE 'approved' END,
    'is_public', v_profile.is_public,
    'preferred_language', v_profile.preferred_language,
    'avatar_path', v_profile.avatar_path,
    'cover_path', v_profile.cover_path,
    'bio', CASE WHEN v_is_owner OR v_is_admin OR NOT v_profile.hide_bio THEN v_profile.bio ELSE NULL END,
    'faculty', v_faculty,
    'graduation_year', CASE WHEN v_is_owner OR v_is_admin OR NOT v_profile.hide_graduation_year THEN v_profile.graduation_year ELSE NULL END,
    'badges', v_badges,
    'created_at', v_profile.created_at
  );
END;
$$;

-- Privacy-Masked Approved Campus Directory
CREATE OR REPLACE FUNCTION public.list_campus_directory(
  p_search text DEFAULT NULL,
  p_faculty_id uuid DEFAULT NULL,
  p_limit integer DEFAULT 24,
  p_offset integer DEFAULT 0
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_limit integer := LEAST(GREATEST(coalesce(p_limit, 24), 1), 60);
  v_offset integer := GREATEST(coalesce(p_offset, 0), 0);
  v_q text := NULLIF(trim(coalesce(p_search, '')), '');
  v_results jsonb;
BEGIN
  IF v_uid IS NULL OR (NOT app_auth.is_approved_campus_member() AND NOT app_auth.is_authorized_admin()) THEN
    RAISE EXCEPTION 'Approved campus membership required' USING ERRCODE = '42501';
  END IF;

  SELECT coalesce(jsonb_agg(item), '[]'::jsonb) INTO v_results
  FROM (
    SELECT jsonb_build_object(
      'id', p.id,
      'display_name', p.display_name,
      'username', p.username,
      'role', p.role,
      'avatar_path', p.avatar_path,
      'bio', CASE WHEN p.hide_bio THEN NULL ELSE p.bio END,
      'graduation_year', CASE WHEN p.hide_graduation_year THEN NULL ELSE p.graduation_year END,
      'faculty', CASE
        WHEN p.hide_faculty OR cf.id IS NULL THEN NULL
        ELSE jsonb_build_object('id', cf.id, 'name_en', cf.name_en, 'name_ar', cf.name_ar, 'slug', cf.slug)
      END,
      'badges', (
        SELECT coalesce(jsonb_agg(jsonb_build_object(
          'id', rb.id,
          'badge_type', rb.badge_type,
          'badge_label_en', rb.badge_label_en,
          'badge_label_ar', rb.badge_label_ar
        )), '[]'::jsonb)
        FROM public.role_badges rb
        WHERE rb.profile_id = p.id AND rb.is_verified = true AND rb.revoked_at IS NULL
      )
    ) AS item
    FROM public.profiles p
    LEFT JOIN public.campus_faculties cf ON cf.id = p.faculty_id
    WHERE p.status = 'approved'
      AND p.email_verified = true
      AND p.onboarding_completed = true
      AND p.is_public = true
      AND p.deletion_status <> 'completed'
      AND (
        p_faculty_id IS NULL
        OR (p.faculty_id = p_faculty_id AND p.hide_faculty = false)
      )
      AND (
        v_q IS NULL
        OR p.display_name ILIKE ('%' || v_q || '%')
        OR p.username ILIKE ('%' || v_q || '%')
      )
    ORDER BY p.created_at DESC
    LIMIT v_limit OFFSET v_offset
  ) sub;

  RETURN v_results;
END;
$$;

-- Basic Data Rights RPCs
CREATE OR REPLACE FUNCTION public.request_data_export()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_profile public.profiles%ROWTYPE;
  v_email text;
  v_events jsonb;
  v_badges jsonb;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required' USING ERRCODE = '42501';
  END IF;

  UPDATE public.profiles
  SET data_export_requested_at = now(),
      updated_at = now()
  WHERE id = v_uid
  RETURNING * INTO v_profile;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Profile not found' USING ERRCODE = 'P0002';
  END IF;

  SELECT u.email INTO v_email FROM auth.users u WHERE u.id = v_uid;

  SELECT coalesce(jsonb_agg(jsonb_build_object(
    'action', ae.action,
    'previous_status', ae.previous_status,
    'new_status', ae.new_status,
    'reason', ae.reason,
    'created_at', ae.created_at
  ) ORDER BY ae.created_at DESC), '[]'::jsonb) INTO v_events
  FROM public.approval_events ae WHERE ae.profile_id = v_uid;

  SELECT coalesce(jsonb_agg(jsonb_build_object(
    'badge_type', rb.badge_type,
    'is_verified', rb.is_verified,
    'verified_at', rb.verified_at,
    'revoked_at', rb.revoked_at
  )), '[]'::jsonb) INTO v_badges
  FROM public.role_badges rb WHERE rb.profile_id = v_uid;

  PERFORM app_internal.write_audit_log(
    v_profile.campus_id, v_uid, 'user.data_export_requested', 'profile', v_uid, '{}'::jsonb
  );

  RETURN jsonb_build_object(
    'exported_at', now(),
    'account', jsonb_build_object(
      'id', v_profile.id,
      'email', v_email,
      'display_name', v_profile.display_name,
      'username', v_profile.username,
      'faculty_id', v_profile.faculty_id,
      'graduation_year', v_profile.graduation_year,
      'preferred_language', v_profile.preferred_language,
      'bio', v_profile.bio,
      'status', v_profile.status,
      'role', v_profile.role,
      'is_public', v_profile.is_public,
      'hide_bio', v_profile.hide_bio,
      'hide_faculty', v_profile.hide_faculty,
      'hide_graduation_year', v_profile.hide_graduation_year,
      'deletion_status', v_profile.deletion_status,
      'created_at', v_profile.created_at
    ),
    'approval_history', v_events,
    'role_badges', v_badges
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.request_account_deletion(p_reason text DEFAULT NULL)
RETURNS public.profiles
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_profile public.profiles%ROWTYPE;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required' USING ERRCODE = '42501';
  END IF;

  UPDATE public.profiles
  SET deletion_status = 'requested',
      deletion_requested_at = now(),
      deletion_reason = NULLIF(trim(coalesce(p_reason, '')), ''),
      updated_at = now()
  WHERE id = v_uid
  RETURNING * INTO v_profile;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Profile not found' USING ERRCODE = 'P0002';
  END IF;

  PERFORM app_internal.write_audit_log(
    v_profile.campus_id, v_uid, 'user.deletion_requested', 'profile', v_uid,
    jsonb_build_object('has_reason', v_profile.deletion_reason IS NOT NULL)
  );

  RETURN v_profile;
END;
$$;

CREATE OR REPLACE FUNCTION public.cancel_account_deletion()
RETURNS public.profiles
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_uid uuid := (SELECT auth.uid());
  v_profile public.profiles%ROWTYPE;
BEGIN
  IF v_uid IS NULL THEN
    RAISE EXCEPTION 'Authentication required' USING ERRCODE = '42501';
  END IF;

  UPDATE public.profiles
  SET deletion_status = 'cancelled',
      updated_at = now()
  WHERE id = v_uid AND deletion_status = 'requested'
  RETURNING * INTO v_profile;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'No cancellable deletion request found' USING ERRCODE = 'P0002';
  END IF;

  PERFORM app_internal.write_audit_log(
    v_profile.campus_id, v_uid, 'user.deletion_cancelled', 'profile', v_uid, '{}'::jsonb
  );

  RETURN v_profile;
END;
$$;

-- 4. Administrative RPCs (verify admin membership inside SECURITY DEFINER)

CREATE OR REPLACE FUNCTION public.admin_transition_account_status(
  p_profile_id uuid,
  p_action text,
  p_reason text DEFAULT NULL,
  p_role text DEFAULT NULL
)
RETURNS public.profiles
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_actor uuid := (SELECT auth.uid());
  v_profile public.profiles%ROWTYPE;
  v_prev_status text;
  v_next_status text;
  v_clean_reason text := NULLIF(trim(coalesce(p_reason, '')), '');
  v_audit_action text;
BEGIN
  IF v_actor IS NULL OR NOT app_auth.is_authorized_admin() THEN
    RAISE EXCEPTION 'Authorized administrator membership required' USING ERRCODE = '42501';
  END IF;

  IF p_action NOT IN ('approve', 'reject', 'suspend', 'restore') THEN
    RAISE EXCEPTION 'Unsupported lifecycle action' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO v_profile FROM public.profiles WHERE id = p_profile_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Target profile not found' USING ERRCODE = 'P0002';
  END IF;

  v_prev_status := v_profile.status;

  IF p_action = 'approve' THEN
    IF v_profile.status NOT IN ('pending', 'rejected') THEN
      RAISE EXCEPTION 'Only pending or rejected accounts can be approved' USING ERRCODE = '22023';
    END IF;
    IF NOT v_profile.email_verified THEN
      RAISE EXCEPTION 'Cannot approve an account before email verification' USING ERRCODE = '22023';
    END IF;
    v_next_status := 'approved';
    v_audit_action := 'user.approved';

    UPDATE public.profiles
    SET status = 'approved',
        rejection_reason = NULL,
        suspension_reason = NULL,
        role = CASE WHEN p_role IN ('student', 'faculty', 'staff', 'admin') THEN p_role ELSE role END,
        updated_at = now()
    WHERE id = p_profile_id
    RETURNING * INTO v_profile;

  ELSIF p_action = 'reject' THEN
    IF v_clean_reason IS NULL OR char_length(v_clean_reason) < 5 THEN
      RAISE EXCEPTION 'A clear rejection reason (minimum 5 characters) is mandatory' USING ERRCODE = '22023';
    END IF;
    IF v_profile.status <> 'pending' THEN
      RAISE EXCEPTION 'Only pending accounts can be rejected' USING ERRCODE = '22023';
    END IF;
    v_next_status := 'rejected';
    v_audit_action := 'user.rejected';

    UPDATE public.profiles
    SET status = 'rejected',
        rejection_reason = v_clean_reason,
        updated_at = now()
    WHERE id = p_profile_id
    RETURNING * INTO v_profile;

  ELSIF p_action = 'suspend' THEN
    IF p_profile_id = v_actor THEN
      RAISE EXCEPTION 'Administrators cannot suspend their own account' USING ERRCODE = '42501';
    END IF;
    IF v_clean_reason IS NULL OR char_length(v_clean_reason) < 5 THEN
      RAISE EXCEPTION 'A suspension reason (minimum 5 characters) is mandatory' USING ERRCODE = '22023';
    END IF;
    IF v_profile.status = 'suspended' THEN
      RAISE EXCEPTION 'Account is already suspended' USING ERRCODE = '22023';
    END IF;
    v_next_status := 'suspended';
    v_audit_action := 'user.suspended';

    UPDATE public.profiles
    SET status = 'suspended',
        suspension_reason = v_clean_reason,
        updated_at = now()
    WHERE id = p_profile_id
    RETURNING * INTO v_profile;

  ELSIF p_action = 'restore' THEN
    IF v_profile.status <> 'suspended' THEN
      RAISE EXCEPTION 'Only suspended accounts can be restored' USING ERRCODE = '22023';
    END IF;
    v_next_status := 'approved';
    v_audit_action := 'user.suspension_removed';

    UPDATE public.profiles
    SET status = 'approved',
        suspension_reason = NULL,
        updated_at = now()
    WHERE id = p_profile_id
    RETURNING * INTO v_profile;
  END IF;

  INSERT INTO public.approval_events (
    campus_id, profile_id, actor_id, action, previous_status, new_status, reason
  )
  VALUES (
    v_profile.campus_id, p_profile_id, v_actor, p_action, v_prev_status, v_next_status, v_clean_reason
  );

  PERFORM app_internal.write_audit_log(
    v_profile.campus_id,
    v_actor,
    v_audit_action,
    'profile',
    p_profile_id,
    jsonb_build_object(
      'previous_status', v_prev_status,
      'new_status', v_next_status,
      'has_reason', v_clean_reason IS NOT NULL
    )
  );

  RETURN v_profile;
END;
$$;

CREATE OR REPLACE FUNCTION public.admin_assign_user_role(
  p_profile_id uuid,
  p_role text
)
RETURNS public.profiles
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_actor uuid := (SELECT auth.uid());
  v_profile public.profiles%ROWTYPE;
  v_prev_role text;
BEGIN
  IF v_actor IS NULL OR NOT app_auth.is_authorized_admin() THEN
    RAISE EXCEPTION 'Authorized administrator membership required' USING ERRCODE = '42501';
  END IF;

  IF p_role NOT IN ('student', 'faculty', 'staff', 'admin') THEN
    RAISE EXCEPTION 'Invalid account role' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO v_profile FROM public.profiles WHERE id = p_profile_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Target profile not found' USING ERRCODE = 'P0002';
  END IF;

  v_prev_role := v_profile.role;

  UPDATE public.profiles
  SET role = p_role,
      updated_at = now()
  WHERE id = p_profile_id
  RETURNING * INTO v_profile;

  PERFORM app_internal.write_audit_log(
    v_profile.campus_id,
    v_actor,
    'user.role_assigned',
    'profile',
    p_profile_id,
    jsonb_build_object('previous_role', v_prev_role, 'new_role', p_role)
  );

  RETURN v_profile;
END;
$$;

CREATE OR REPLACE FUNCTION public.admin_assign_role_badge(
  p_profile_id uuid,
  p_badge_type text,
  p_label_en text DEFAULT NULL,
  p_label_ar text DEFAULT NULL
)
RETURNS public.role_badges
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_actor uuid := (SELECT auth.uid());
  v_profile public.profiles%ROWTYPE;
  v_badge public.role_badges%ROWTYPE;
BEGIN
  IF v_actor IS NULL OR NOT app_auth.is_badge_manager() THEN
    RAISE EXCEPTION 'Authorized badge manager membership required' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_profile FROM public.profiles WHERE id = p_profile_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Target profile not found' USING ERRCODE = 'P0002';
  END IF;

  INSERT INTO public.role_badges (
    campus_id,
    profile_id,
    badge_type,
    badge_label_en,
    badge_label_ar,
    is_verified,
    verified_by,
    verified_at
  )
  VALUES (
    v_profile.campus_id,
    p_profile_id,
    p_badge_type,
    NULLIF(trim(coalesce(p_label_en, '')), ''),
    NULLIF(trim(coalesce(p_label_ar, '')), ''),
    true,
    v_actor,
    now()
  )
  RETURNING * INTO v_badge;

  PERFORM app_internal.write_audit_log(
    v_profile.campus_id,
    v_actor,
    'badge.verified',
    'role_badge',
    v_badge.id,
    jsonb_build_object('profile_id', p_profile_id, 'badge_type', p_badge_type)
  );

  RETURN v_badge;
END;
$$;

CREATE OR REPLACE FUNCTION public.admin_revoke_role_badge(
  p_badge_id uuid,
  p_reason text DEFAULT NULL
)
RETURNS public.role_badges
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_actor uuid := (SELECT auth.uid());
  v_badge public.role_badges%ROWTYPE;
BEGIN
  IF v_actor IS NULL OR NOT app_auth.is_badge_manager() THEN
    RAISE EXCEPTION 'Authorized badge manager membership required' USING ERRCODE = '42501';
  END IF;

  UPDATE public.role_badges
  SET is_verified = false,
      revoked_by = v_actor,
      revoked_at = now(),
      revoke_reason = NULLIF(trim(coalesce(p_reason, '')), '')
  WHERE id = p_badge_id AND revoked_at IS NULL
  RETURNING * INTO v_badge;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Active badge not found' USING ERRCODE = 'P0002';
  END IF;

  PERFORM app_internal.write_audit_log(
    v_badge.campus_id,
    v_actor,
    'badge.revoked',
    'role_badge',
    v_badge.id,
    jsonb_build_object('profile_id', v_badge.profile_id, 'badge_type', v_badge.badge_type)
  );

  RETURN v_badge;
END;
$$;

CREATE OR REPLACE FUNCTION public.admin_create_invite_code(
  p_campus_id uuid,
  p_code_hash text,
  p_code_prefix text,
  p_label text DEFAULT NULL,
  p_max_uses integer DEFAULT 1,
  p_expires_at timestamptz DEFAULT NULL
)
RETURNS public.invite_codes
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_actor uuid := (SELECT auth.uid());
  v_invite public.invite_codes%ROWTYPE;
BEGIN
  IF v_actor IS NULL OR NOT app_auth.is_authorized_admin() THEN
    RAISE EXCEPTION 'Authorized administrator membership required' USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.invite_codes (
    campus_id, code_hash, code_prefix, label, max_uses, expires_at, created_by
  )
  VALUES (
    p_campus_id,
    p_code_hash,
    p_code_prefix,
    NULLIF(trim(coalesce(p_label, '')), ''),
    p_max_uses,
    p_expires_at,
    v_actor
  )
  RETURNING * INTO v_invite;

  PERFORM app_internal.write_audit_log(
    p_campus_id,
    v_actor,
    'invite.created',
    'invite_code',
    v_invite.id,
    jsonb_build_object('code_prefix', p_code_prefix, 'max_uses', p_max_uses, 'has_expiry', p_expires_at IS NOT NULL)
  );

  RETURN v_invite;
END;
$$;

CREATE OR REPLACE FUNCTION public.admin_toggle_invite_code(
  p_invite_id uuid,
  p_is_active boolean
)
RETURNS public.invite_codes
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_actor uuid := (SELECT auth.uid());
  v_invite public.invite_codes%ROWTYPE;
BEGIN
  IF v_actor IS NULL OR NOT app_auth.is_authorized_admin() THEN
    RAISE EXCEPTION 'Authorized administrator membership required' USING ERRCODE = '42501';
  END IF;

  UPDATE public.invite_codes
  SET is_active = p_is_active,
      deactivated_by = CASE WHEN NOT p_is_active THEN v_actor ELSE NULL END,
      deactivated_at = CASE WHEN NOT p_is_active THEN now() ELSE NULL END,
      updated_at = now()
  WHERE id = p_invite_id
  RETURNING * INTO v_invite;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Invite code not found' USING ERRCODE = 'P0002';
  END IF;

  PERFORM app_internal.write_audit_log(
    v_invite.campus_id,
    v_actor,
    CASE WHEN p_is_active THEN 'invite.reactivated' ELSE 'invite.deactivated' END,
    'invite_code',
    v_invite.id,
    jsonb_build_object('code_prefix', v_invite.code_prefix)
  );

  RETURN v_invite;
END;
$$;

-- Restrict public RPC execute permissions to authenticated + service_role (never anon)
REVOKE ALL ON FUNCTION public.check_username_available(text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.complete_onboarding_profile(text, text, uuid, smallint, text, text, text, text, boolean, boolean, boolean, boolean) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.resubmit_rejected_application(text, text, uuid, smallint, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.get_member_profile(text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.list_campus_directory(text, uuid, integer, integer) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.request_data_export() FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.request_account_deletion(text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.cancel_account_deletion() FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.admin_transition_account_status(uuid, text, text, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.admin_assign_user_role(uuid, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.admin_assign_role_badge(uuid, text, text, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.admin_revoke_role_badge(uuid, text) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.admin_create_invite_code(uuid, text, text, text, integer, timestamptz) FROM PUBLIC, anon;
REVOKE ALL ON FUNCTION public.admin_toggle_invite_code(uuid, boolean) FROM PUBLIC, anon;

GRANT EXECUTE ON FUNCTION public.check_username_available(text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.complete_onboarding_profile(text, text, uuid, smallint, text, text, text, text, boolean, boolean, boolean, boolean) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.resubmit_rejected_application(text, text, uuid, smallint, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.get_member_profile(text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.list_campus_directory(text, uuid, integer, integer) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.request_data_export() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.request_account_deletion(text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.cancel_account_deletion() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.admin_transition_account_status(uuid, text, text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.admin_assign_user_role(uuid, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.admin_assign_role_badge(uuid, text, text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.admin_revoke_role_badge(uuid, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.admin_create_invite_code(uuid, text, text, text, integer, timestamptz) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.admin_toggle_invite_code(uuid, boolean) TO authenticated, service_role;
