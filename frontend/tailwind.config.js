/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        ink: {
          950: '#060b13',
          900: '#08111e',
          850: '#0b1627',
          800: '#0e1b2f',
          750: '#12233a',
          700: '#182c46',
        },
        edge: '#1c3049',
        cyan: {
          300: '#67e8f9',
          400: '#22d3ee',
          500: '#06b6d4',
        },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', '"Segoe UI"', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['"IBM Plex Mono"', 'ui-monospace', 'SFMono-Regular', 'Consolas', 'monospace'],
      },
      boxShadow: {
        panel: '0 18px 45px -28px rgba(0, 0, 0, 0.8)',
        glow: '0 0 0 1px rgba(34, 211, 238, 0.16), 0 12px 40px -22px rgba(34, 211, 238, 0.35)',
      },
    },
  },
  plugins: [],
};
