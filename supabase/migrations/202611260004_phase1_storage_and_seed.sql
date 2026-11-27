-- ============================================================================
-- Oustians V2 — Phase 1: Identity, Authentication, Trust & Administration
-- Migration 0004: Private Storage Bucket & Obour University Seed Data
-- ============================================================================

-- Private media bucket for avatars and covers (never public by default)
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'profile-media',
  'profile-media',
  false,
  5242880,
  ARRAY['image/jpeg', 'image/png', 'image/webp']
)
ON CONFLICT (id) DO UPDATE
SET public = false,
    file_size_limit = 5242880,
    allowed_mime_types = ARRAY['image/jpeg', 'image/png', 'image/webp'];

-- Storage RLS: users can manage ONLY objects inside their own {user_id}/... prefix
-- Upsert requires SELECT + INSERT + UPDATE
CREATE POLICY "profile_media_select_own_or_admin"
  ON storage.objects FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'profile-media'
    AND (
      (storage.foldername(name))[1] = (SELECT auth.uid())::text
      OR app_auth.is_authorized_admin()
    )
  );

CREATE POLICY "profile_media_insert_own"
  ON storage.objects FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'profile-media'
    AND (storage.foldername(name))[1] = (SELECT auth.uid())::text
  );

CREATE POLICY "profile_media_update_own"
  ON storage.objects FOR UPDATE
  TO authenticated
  USING (
    bucket_id = 'profile-media'
    AND (storage.foldername(name))[1] = (SELECT auth.uid())::text
  )
  WITH CHECK (
    bucket_id = 'profile-media'
    AND (storage.foldername(name))[1] = (SELECT auth.uid())::text
  );

CREATE POLICY "profile_media_delete_own"
  ON storage.objects FOR DELETE
  TO authenticated
  USING (
    bucket_id = 'profile-media'
    AND (storage.foldername(name))[1] = (SELECT auth.uid())::text
  );

-- Seed Obour University (OUST) Campus & Faculties
INSERT INTO public.campuses (id, name_en, name_ar, slug, is_active)
VALUES (
  '11111111-1111-1111-1111-111111111101',
  'Obour University',
  'جامعة العبور',
  'oust',
  true
)
ON CONFLICT (slug) DO NOTHING;

INSERT INTO public.campus_faculties (id, campus_id, name_en, name_ar, slug, is_active)
VALUES
  ('22222222-2222-2222-2222-222222222101', '11111111-1111-1111-1111-111111111101', 'Faculty of Engineering', 'كلية الهندسة', 'engineering', true),
  ('22222222-2222-2222-2222-222222222102', '11111111-1111-1111-1111-111111111101', 'Faculty of Computer Science & AI', 'كلية علوم الحاسب والذكاء الاصطناعي', 'computer-science', true),
  ('22222222-2222-2222-2222-222222222103', '11111111-1111-1111-1111-111111111101', 'Faculty of Business & Economics', 'كلية التجارة وإدارة الأعمال', 'business', true),
  ('22222222-2222-2222-2222-222222222104', '11111111-1111-1111-1111-111111111101', 'Faculty of Arts & Humanities', 'كلية الآداب والعلوم الإنسانية', 'arts', true),
  ('22222222-2222-2222-2222-222222222105', '11111111-1111-1111-1111-111111111101', 'Faculty of Pharmacy', 'كلية الصيدلة', 'pharmacy', true),
  ('22222222-2222-2222-2222-222222222106', '11111111-1111-1111-1111-111111111101', 'Faculty of Physical Therapy', 'كلية العلاج الطبيعي', 'physical-therapy', true)
ON CONFLICT (campus_id, slug) DO NOTHING;
