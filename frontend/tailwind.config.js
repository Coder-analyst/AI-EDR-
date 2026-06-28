/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        "edr-bg": "#0f1117",
        "edr-card": "#1a1d2e",
        "edr-border": "#2a2d3e",
        "edr-accent": "#6366f1",
        "edr-danger": "#ef4444",
        "edr-warn": "#f59e0b",
        "edr-safe": "#10b981",
      },
    },
  },
  plugins: [],
};
