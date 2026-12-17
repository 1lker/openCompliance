// Only send to the parent named in the challenge. Never accept a parent message.
const challenge = document.currentScript.dataset.challenge;
const query = new URLSearchParams(location.search);
const origin = query.get("origin");
if (window.parent !== window && origin) {
  window.parent.postMessage({ type: "embed-challenge", challenge }, origin);
  const deadline = Date.now() + 60000;
  async function finish() {
    const response = await fetch("/api/embed/finish" + location.search, { method: "POST" });
    if (response.status === 204) location.replace("/?embed=1");
    else if (response.status === 202 && Date.now() < deadline) setTimeout(finish, 1000);
  }
  setTimeout(finish, 500);
}
