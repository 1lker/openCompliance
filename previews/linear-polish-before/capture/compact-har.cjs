// Writes app.har from app.full.har. Usage: node compact-har.cjs   (capture.cjs runs it at the end of a run)
// app.full.har holds every /api call of the run (each page load asks again for the same large lists, so it is about
// 250 MB). app.har is the same recording with repeats removed: the first entry of each method, URL, request body,
// status and response body is kept, in order, and requests the browser cancelled on navigation (status -1) are
// dropped. Session cookies and other credentials are removed from app.har, so it can be shared.
const fs = require("fs");
const path = require("path");
const SECRET_HEADER = /^(cookie|set-cookie|authorization|x-csrf-token|x-xsrf-token)$/i;

function compactHar(dir = __dirname) {
  const har = JSON.parse(fs.readFileSync(path.join(dir, "app.full.har"), "utf8"));
  const kept = new Set();
  const before = har.log.entries.length;
  har.log.entries = har.log.entries.filter((entry) => {
    if (entry.response.status < 0) return false;
    const key = [entry.request.method, entry.request.url, entry.request.postData?.text || "", entry.response.status,
      entry.response.content?.text || ""].join("\u0000");
    if (kept.has(key)) return false;
    kept.add(key);
    return true;
  });
  for (const entry of har.log.entries) {
    for (const side of [entry.request, entry.response]) {
      side.headers = (side.headers || []).filter((h) => !SECRET_HEADER.test(h.name));
      side.cookies = [];
    }
  }
  fs.writeFileSync(path.join(dir, "app.har"), JSON.stringify(har));
  console.log(`HAR entries ${before} -> ${har.log.entries.length}`);
}

module.exports = compactHar;
if (require.main === module) compactHar();
