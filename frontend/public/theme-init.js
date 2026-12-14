// Apply the saved theme before the first paint to avoid a light/dark flash.
// Mirrors src/lib/theme.ts (storage key "theme"). A file rather than an inline script, so the
// Content-Security-Policy of nginx.conf can forbid inline scripts.
(function () {
  try {
    var stored = localStorage.getItem("theme");
    var dark =
      stored === "dark" ||
      (stored !== "light" &&
        matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", dark);
    document.documentElement.style.colorScheme = dark ? "dark" : "light";
  } catch (_) {}
})();
