-- supabase/migrations/2026xx_rls_policies.sql
-- Phase 1 RLS policies for core tables

-- 1. profiles: owners see their own row; admins see all
CREATE POLICY "profiles_owner_select" ON public.profiles
  FOR SELECT USING (auth.uid() = id);
CREATE POLICY "profiles_owner_update" ON public.profiles
  FOR UPDATE USING (auth.uid() = id);
CREATE POLICY "profiles_admin_select" ON public.profiles
  FOR SELECT USING (EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = auth.uid() AND p.role = 'admin'));
CREATE POLICY "profiles_admin_update" ON public.profiles
  FOR UPDATE USING (EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = auth.uid() AND p.role = 'admin'));
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

-- 2. invite_codes: only admins can insert / update / delete; anyone can select active codes
CREATE POLICY "invite_codes_admin_all" ON public.invite_codes
  FOR ALL USING (EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = auth.uid() AND p.role = 'admin'));
CREATE POLICY "invite_codes_active_select" ON public.invite_codes
  FOR SELECT USING (is_active = true);
ALTER TABLE public.invite_codes ENABLE ROW LEVEL SECURITY;

-- 3. invite_redemptions: owners of the redemption can select/update their own row; admins can view all
CREATE POLICY "redemptions_owner" ON public.invite_redemptions
  FOR ALL USING (auth.uid() = user_id);
CREATE POLICY "redemptions_admin" ON public.invite_redemptions
  FOR SELECT USING (EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = auth.uid() AND p.role = 'admin'));
ALTER TABLE public.invite_redemptions ENABLE ROW LEVEL SECURITY;

-- 4. approval_events: only admins can read, owners can insert their own events via functions (handled in app logic)
CREATE POLICY "approval_events_admin" ON public.approval_events
  FOR SELECT USING (EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = auth.uid() AND p.role = 'admin'));
ALTER TABLE public.approval_events ENABLE ROW LEVEL SECURITY;

-- 5. role_badges: admins can manage, owners can view their own badge
CREATE POLICY "role_badges_owner" ON public.role_badges
  FOR SELECT USING (auth.uid() = profile_id);
CREATE POLICY "role_badges_admin" ON public.role_badges
  FOR ALL USING (EXISTS (SELECT 1 FROM public.profiles p WHERE p.id = auth.uid() AND p.role = 'admin'));
ALTER TABLE public.role_badges ENABLE ROW LEVEL SECURITY;
