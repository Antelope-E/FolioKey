/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        canvas: "rgb(var(--bg-canvas) / <alpha-value>)",
        sidebar: "rgb(var(--bg-sidebar) / <alpha-value>)",
        card: "rgb(var(--bg-card) / <alpha-value>)",
        cardHover: "rgb(var(--bg-card-hover) / <alpha-value>)",
        modal: "rgb(var(--bg-modal) / <alpha-value>)",
        input: "rgb(var(--bg-input) / <alpha-value>)",
        elevated: "rgb(var(--bg-elevated) / <alpha-value>)",
        line: "rgb(var(--border-base) / <alpha-value>)",
        hairline: "var(--border-hairline)",
        ink: "rgb(var(--text-primary) / <alpha-value>)",
        inkSub: "rgb(var(--text-secondary) / <alpha-value>)",
        inkMuted: "rgb(var(--text-muted) / <alpha-value>)",
        accent: "rgb(var(--accent) / <alpha-value>)",
        "code-hero": "rgb(var(--code-hero) / <alpha-value>)",
        danger: "rgb(var(--danger) / <alpha-value>)",
        warn: "rgb(var(--warning) / <alpha-value>)",
        success: "rgb(var(--success) / <alpha-value>)",
      },
      fontFamily: {
        sans: ['"Segoe UI"', '"Microsoft YaHei UI"', "system-ui", "sans-serif"],
        mono: ['"Cascadia Mono"', '"JetBrains Mono"', "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
