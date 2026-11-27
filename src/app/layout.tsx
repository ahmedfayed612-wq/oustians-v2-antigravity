// src/app/layout.tsx
import './globals.css';
import { NextIntlClientProvider } from 'next-intl';
import { cookies } from 'next/headers';
import { ReactNode } from 'react';

export default function RootLayout({ children }: { children: ReactNode }) {
  const locale = cookies().get('NEXT_LOCALE')?.value ?? 'en';
  // Dynamically import messages based on locale
  const messages = require(`../messages/${locale}.json`);
  return (
    <html lang={locale} dir={locale === 'ar' ? 'rtl' : 'ltr'}>
      <body>
        <NextIntlClientProvider locale={locale} messages={messages}>
          {children}
        </NextIntlClientProvider>
      </body>
    </html>
  );
}
