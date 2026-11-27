// src/middleware.ts
import { supabaseServerClient } from './lib/supabase/server';
import { NextRequest, NextResponse } from 'next/server';

/**
 * Middleware used by Next.js 16 to handle Supabase auth cookie refresh.
 * It runs for every request (except static assets) and ensures the
 * Supabase auth session is refreshed when needed.
 */
export async function middleware(request: NextRequest) {
  const response = NextResponse.next();
  const supabase = supabaseServerClient();
  // Refresh session if a refresh token exists
  const { data, error } = await supabase.auth.refreshSession();
  if (error) {
    // If refresh fails, clear auth cookie to force re‑login
    supabase.auth.signOut();
    return response;
  }
  if (data.session) {
    // Set the updated auth cookie from supabase client
    const setCookie = supabase.auth.getSessionCookie();
    if (setCookie) response.headers.append('Set-Cookie', setCookie);
  }
  return response;
}

// Apply the middleware to all routes except static files and API routes that manage auth directly.
export const config = {
  matcher: ['/:path*'],
};
