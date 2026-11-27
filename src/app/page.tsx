// src/app/page.tsx
import Link from 'next/link';

export default function HomePage() {
  return (
    <main className="flex min-h-screen flex-col items-center justify-center p-8">
      <h1 className="text-4xl font-bold text-primary mb-4">Welcome to Oustians V2</h1>
      <p className="text-muted mb-6">Your trusted university community platform.</p>
      <Link
        href="/dashboard"
        className="rounded-md bg-primary px-4 py-2 text-white hover:bg-primary/90 transition"
      >
        Go to Dashboard
      </Link>
    </main>
  );
}
