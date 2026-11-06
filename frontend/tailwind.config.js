/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // Neutral "pro tool" palette: near-black zinc, no tinted blues.
        ink: {
          950: '#0a0a0b',
          900: '#111113',
          850: '#161618',
          800: '#1b1b1e',
          700: '#27272a',
          600: '#3f3f46',
        },
        // Semantic only: these colour findings, never decoration.
        severity: {
          critical: '#f43f5e',
          high: '#fb923c',
          medium: '#facc15',
          low: '#38bdf8',
          info: '#94a3b8',
        },
        accent: {
          DEFAULT: '#60a5fa',
          soft: '#3b82f6',
        },
      },
      fontFamily: {
        sans: ['Inter', 'Segoe UI', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Cascadia Code', 'Consolas', 'monospace'],
      },
      boxShadow: {
        panel: '0 24px 60px -40px rgba(0,0,0,0.9)',
      },
    },
  },
  plugins: [],
};
