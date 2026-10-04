/**
 * ThreatTrace AI — Canonical Stitch Design Tokens
 * 
 * Sourced directly from DESIGN.md: ThreatTrace Precision Intelligence
 */

export const DESIGN_TOKENS = {
  colors: {
    // Core Layout Palette (Stitch Precision Intelligence)
    background: '#f1fcf5',
    surface: '#ffffff',
    surfaceLow: '#ebf6ef',
    surfaceContainer: '#e5f1ea',
    surfaceHigh: '#dfebe4',
    primary: '#003b1b',
    primaryContainer: '#14532d',
    secondary: '#0a6c44',
    secondaryContainer: '#9ff5c1',
    muted: '#717970',
    textPrimary: '#141e1a',
    border: '#c0c9be',

    // Epistemic Evidence Tiers
    badges: {
      observed: '#238636',     // Observed / Hard telemetry
      reconstructed: '#B7791F',// Reconstructed / Inferred
      predicted: '#2563EB',    // Predicted / Model extrapolation
      critical: '#C53030',     // Critical / Exploited CVE / Severe
      info: '#176B67',         // CTI Source / Metadata
      success: '#2F855A',      // Success / Verified
      disabled: '#6B7280',     // Insufficient Evidence / Muted
    }
  },
  typography: {
    fontFamily: {
      sans: ['Hanken Grotesk', 'Inter', 'system-ui', 'sans-serif'],
      headline: ['Hanken Grotesk', 'sans-serif'],
      mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
    },
    fontSize: {
      xs: '0.75rem',    // 12px
      sm: '0.8125rem',  // 13px
      base: '0.9375rem',// 15px
      lg: '1.125rem',   // 18px
      xl: '1.5rem',     // 24px
      '2xl': '2rem',    // 32px
    }
  },
  spacing: {
    xs: '0.25rem',
    sm: '0.5rem',
    md: '0.75rem',
    lg: '1rem',
    xl: '1.5rem',
  },
  radii: {
    sm: '0.125rem',
    DEFAULT: '0.25rem',
    md: '0.375rem',
    lg: '0.5rem',
    xl: '0.75rem',
    full: '9999px',
  },
  shadows: {
    card: '0 1px 3px rgba(0, 0, 0, 0.04), 0 1px 2px rgba(0, 0, 0, 0.02)',
    dropdown: '0 10px 25px -5px rgba(20, 30, 26, 0.1)',
    active: '0 0 0 2px #003b1b',
  }
};

export default DESIGN_TOKENS;
