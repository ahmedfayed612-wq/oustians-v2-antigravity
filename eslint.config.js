export default [
  {
    // Enable Next.js lint rules
    files: ['**/*.{js,ts,jsx,tsx}'],
    languageOptions: {
      ecmaVersion: 'latest',
      sourceType: 'module',
    },
    extends: ['next', 'next/core-web-vitals'],
    rules: {},
  },
];
