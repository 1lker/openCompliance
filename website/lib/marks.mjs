// Owners' logos, taken from the files the app shows (apps/web/src/ui/marks/assets; manifest.ts
// there records where each came from and its owner's rules). They are written into the page: as
// separate files they were most of its requests, and the host answered some of a quick run of
// requests with a security check instead of the image.
import { readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { markup } from "./html.mjs";

const assets = fileURLToPath(new URL("../../apps/web/src/ui/marks/assets", import.meta.url));

// name, file on light, file on dark (when the owner offers one)
const marks = {
  AWS: ["aws-light.svg", "aws-dark.svg"],
  "Google Cloud": ["google-cloud.svg"],
  Azure: ["azure.svg"],
  GitHub: ["github-invertocat-black.svg", "github-invertocat-white.svg"],
  GitLab: ["gitlab.svg"],
  Okta: ["okta-light.svg", "okta-dark.svg"],
  "Entra ID": ["entra.svg"],
  "Google Workspace": ["google-workspace.svg"],
  Cloudflare: ["cloudflare.svg"],
  Kubernetes: ["kubernetes.svg"],
  Snowflake: ["snowflake.svg"],
  "MongoDB Atlas": ["mongodb-atlas-light.svg", "mongodb-atlas-dark.svg"],
  Jira: ["jira.svg"],
  Linear: ["linear-light.svg", "linear-dark.svg"],
  Slack: ["slack.svg"],
  Vercel: ["vercel-light.svg", "vercel-dark.svg"],
  "Jamf Pro": ["jamf-pro.svg"],
  Intune: ["intune.svg"],
  CrowdStrike: ["crowdstrike-falcon-light.svg", "crowdstrike-falcon-dark.svg"],
  Snyk: ["snyk.png"],
  Datadog: ["datadog-light.svg", "datadog-dark.svg"],
  Sentry: ["sentry-light.svg", "sentry-dark.svg"],
  Supabase: ["supabase.svg"],
  Personio: ["personio-light.svg", "personio-dark.svg"],
};

export const markNames = Object.keys(marks);

function dataUrl(file) {
  const content = readFileSync(join(assets, file));
  return extname(file) === ".svg"
    ? `data:image/svg+xml,${encodeURIComponent(content.toString("utf8"))}`
    : `data:image/png;base64,${content.toString("base64")}`;
}

const MARK_SIZE = 24;

// Always beside the name it belongs to, so the image itself is decorative.
export function mark(name) {
  const [light, dark] = marks[name];
  const img = markup`<img class="mark" src="${dataUrl(light)}" width="${MARK_SIZE}" height="${MARK_SIZE}" alt="" decoding="async">`;
  return dark ? markup`<picture><source media="(prefers-color-scheme: dark)" srcset="${dataUrl(dark)}">${img}</picture>` : img;
}
