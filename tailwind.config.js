// tailwind.config.js
/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    "./app/templates/**/*.html", // Mencari semua file .html di dalam folder templates
    "./app/static/src/**/*.js"  // (Opsional) Jika kamu punya JavaScript
  ],
  theme: {
    extend: {},
  },
  plugins: [],
}