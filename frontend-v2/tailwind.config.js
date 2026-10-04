/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        surface: '#f1fcf5',
        'surface-dim': '#d1ddd6',
        'surface-bright': '#f1fcf5',
        'surface-container-lowest': '#ffffff',
        'surface-container-low': '#ebf6ef',
        'surface-container': '#e5f1ea',
        'surface-container-high': '#dfebe4',
        'surface-container-highest': '#dae5de',
        'on-surface': '#141e1a',
        'on-surface-variant': '#404941',
        'inverse-surface': '#28332e',
        'inverse-on-surface': '#e8f3ed',
        outline: '#717970',
        'outline-variant': '#c0c9be',
        'surface-tint': '#2e6a41',
        primary: {
          DEFAULT: '#003b1b',
          container: '#14532d',
          fixed: '#b1f2be',
          'fixed-dim': '#96d5a3',
        },
        'on-primary': '#ffffff',
        'on-primary-container': '#87c695',
        'inverse-primary': '#96d5a3',
        secondary: {
          DEFAULT: '#0a6c44',
          container: '#9ff5c1',
          fixed: '#9ff5c1',
          'fixed-dim': '#83d8a6',
        },
        'on-secondary': '#ffffff',
        'on-secondary-container': '#167249',
        tertiary: {
          DEFAULT: '#003937',
          container: '#00524f',
          fixed: '#a5f0ea',
          'fixed-dim': '#89d4ce',
        },
        'on-tertiary': '#ffffff',
        'on-tertiary-container': '#7bc5c0',
        error: {
          DEFAULT: '#ba1a1a',
          container: '#ffdad6',
        },
        'on-error': '#ffffff',
        'on-error-container': '#93000a',
        background: '#f1fcf5',
        'on-background': '#141e1a',
        'surface-variant': '#dae5de',
        badge: {
          observed: '#238636',
          reconstructed: '#B7791F',
          predicted: '#2563EB',
          critical: '#C53030',
          info: '#176B67',
          success: '#2F855A',
          disabled: '#6B7280',
        }
      },
      spacing: {
        'space-xs': '0.25rem',
        'space-sm': '0.5rem',
        'space-md': '0.75rem',
        'space-lg': '1rem',
        'space-xl': '1.5rem',
        'gutter': '1rem',
        'gutter-dense': '0.5rem',
      },
      fontFamily: {
        sans: ['Hanken Grotesk', 'Inter', 'system-ui', '-apple-system', 'sans-serif'],
        headline: ['Hanken Grotesk', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
      borderRadius: {
        'sm': '0.125rem',
        DEFAULT: '0.25rem',
        'md': '0.375rem',
        'lg': '0.5rem',
        'xl': '0.75rem',
        'card': '0.5rem',
      },
      animation: {
        'shimmer': 'shimmer 2.2s linear infinite',
        'pulse-subtle': 'pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite',
      },
      keyframes: {
        shimmer: {
          '0%': { backgroundPosition: '200% 0' },
          '100%': { backgroundPosition: '-200% 0' },
        },
      }
    },
  },
  plugins: [],
}
