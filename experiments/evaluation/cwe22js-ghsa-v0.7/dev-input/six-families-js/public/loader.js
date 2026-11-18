// Synthetic development data for the five-family scan checks (2026-11-17). Never executed.
// Browser code: the page's own URL decides where the browser sends a request. This is
// client-side request forgery, which CodeQL also tags CWE-918 but which is not a server-side
// request: the CWE-918 family of multi-cwe-v0.6 is not expected to report it.
const params = new URLSearchParams(window.location.search);

fetch("/api/items/" + params.get("item"))
  .then((response) => response.json())
  .then((item) => {
    document.getElementById("name").textContent = item.name;
  });

fetch(window.location.hash.substring(1)).then((response) => response.text());
