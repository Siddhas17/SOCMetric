/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        soc: {
          dark: '#0B1120',      // Main deep cyber navy
          panel: '#1E293B',     // Slate panel background
          border: '#334155',    // Slate border
          cyan: '#06B6D4',      // Primary highlight cyan
          emerald: '#10B981',   // Healthy/True Positive
          amber: '#F59E0B',     // Warning/Degraded
          rose: '#F43F5E',      // Critical issue/Breached
          text: '#F8FAFC',      // Primary text
          muted: '#94A3B8',     // Secondary text
        },
      },
    },
  },
  plugins: [],
};
