// Only send to the parent named in the challenge. Never accept a parent message.
const challenge = document.currentScript.dataset.challenge;
const query = new URLSearchParams(location.search);
const origin = query.get("origin");
const workspace = query.get("workspace");
if (window.parent !== window && origin && workspace) {
  window.parent.postMessage({ type: "embed-challenge", challenge }, origin);
  const deadline = Date.now() + 60000;
  // A fixed path on this site, with the two named values encoded: the page's address never chooses where the request goes.
  const finishUrl =
    "/api/embed/finish?workspace=" + encodeURIComponent(workspace) + "&origin=" + encodeURIComponent(origin);
  async function finish() {
    const response = await fetch(finishUrl, { method: "POST" });
    if (response.status === 204) location.replace("/?embed=1");
    else if (response.status === 202 && Date.now() < deadline) setTimeout(finish, 1000);
  }
  setTimeout(finish, 500);
}
