// Synthetic development data for the four-family scan checks (2026-11-16). Never executed.
// Client-side cross-site scripting (CWE-79): text from the URL and from the DOM written as HTML.
const params = new URLSearchParams(window.location.search);
document.getElementById("result").innerHTML = params.get("q");

function preview() {
  const input = document.getElementById("comment");
  document.getElementById("preview").innerHTML = input.value;
}

// Written as text, not HTML: no cross-site scripting is expected here.
document.getElementById("title").textContent = params.get("title");

document.getElementById("comment").addEventListener("input", preview);
