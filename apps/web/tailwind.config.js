/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        // Dark-first: analysts work long sessions, often alongside terminals.
        surface: { DEFAULT: "#0b0f17", raised: "#131a26", border: "#1f2937" },
        // One hue per entity type, reused by the graph, chips and filters so that a
        // colour always means the same thing wherever it appears.
        entity: {
          email: "#38bdf8",
          domain: "#a78bfa",
          subdomain: "#8b5cf6",
          ip: "#34d399",
          username: "#fbbf24",
          phone: "#fb923c",
          person: "#f472b6",
          organization: "#f87171",
          wallet: "#2dd4bf",
          other: "#94a3b8",
        },
      },
    },
  },
  plugins: [],
};
