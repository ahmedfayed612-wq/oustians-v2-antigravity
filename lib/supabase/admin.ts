// src/lib/supabase/admin.ts
import { createClient } from '@supabase/supabase-js';

// Server‑only Supabase client with SERVICE_ROLE key. Never imported in client code.
export const supabaseAdmin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL ?? '',
  process.env.SUPABASE_SERVICE_ROLE_KEY ?? ''
);
