// tailwind.config.ts
import type { Config } from 'tailwindcss'

export default {
  darkMode: 'class',
  content: [
    './app/**/*.{js,ts,jsx,tsx}',
    './components/**/*.{js,ts,jsx,tsx}',
    './lib/**/*.{js,ts,jsx,tsx}',
  ],
  theme: {
    extend: {
      colors: {
        // Light theme tokens
        background: '#F7F6F1',
        foreground: '#10191C',
        card: '#FFFFFF',
        primary: '#0D5357',
        secondary: '#E8F0EF',
        muted: '#EFEDE4',
        mutedForeground: '#5B6A6E',
        gold: '#BFA02F',
        border: '#E2DFD3',
        destructive: '#B3261E',
        success: '#1E7A4F',
        // Dark theme tokens (prefixed with `dark-` for utility classes)
        'dark-background': '#0E1518',
        'dark-foreground': '#EAF0F1',
        'dark-card': '#151E22',
        'dark-primary': '#62B8C4',
        'dark-secondary': '#1A272C',
        'dark-muted-foreground': '#9AABB0',
        'dark-gold': '#D2B54A',
        'dark-border': '#243238',
      },
      fontFamily: {
        sans: ['"Plus Jakarta Sans"', 'system-ui', 'sans-serif'],
        arabic: ['"IBM Plex Sans Arabic"', 'system-ui', 'sans-serif'],
      },
    },
  },
  plugins: [],
} satisfies Config
