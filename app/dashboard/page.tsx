// src/app/dashboard/page.tsx
import { redirect } from 'next/navigation';
import { supabaseServerClient } from '../../lib/supabase/server';

export default async function DashboardPage() {
  const supabase = supabaseServerClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) {
    // No session – redirect to home or login (login route not yet built)
    redirect('/');
  }
  return (
    <main className="p-8">
      <h1 className="text-3xl font-bold text-primary mb-4">
        Dashboard
      </h1>
      <p className="text-muted">Welcome, {user.email ?? 'User'}!</p>
    </main>
  );
}
