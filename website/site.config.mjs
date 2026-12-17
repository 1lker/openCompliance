// Settings for the public website. Everything here is public: it ends up in the pages.

import { basePath, directories } from "./lib/paths.mjs";

export const site = {
  name: "Open Compliance",
  // The address the site is served at. Canonical URLs, the sitemap and social cards use it.
  url: (process.env.OC_SITE_ORIGIN ?? "https://secoa.ai") + basePath,
  repo: "https://github.com/1lker/openCompliance",
  repoApi: "https://api.github.com/repos/1lker/openCompliance",
  // Pages and directory-based mirrors already serve the guides under their own base path.
  docs: directories ? "/docs" : "https://1lker.github.io/openCompliance/docs/",
  // The public demo with synthetic data. OC_SITE_DEMO_URL="" hides the button.
  demoUrl: process.env.OC_SITE_DEMO_URL ?? "https://compliance.secoa.ai",
  licence: "Apache-2.0",
  // Stars are shown next to the GitHub button once there are at least this many.
  showStarsFrom: 50,
  // Who runs this website, for the privacy notice. Analytics stay off until both are set.
  // Each value can also come from an environment variable, such as one set in the Vercel project.
  operator: {
    name: process.env.OC_SITE_OPERATOR_NAME ?? "",
    email: process.env.OC_SITE_OPERATOR_EMAIL ?? "",
  },
  analytics: {
    // Google Analytics 4 measurement ID, such as G-ABC123XYZ. Empty turns it off.
    googleAnalyticsId: process.env.OC_SITE_GA_ID ?? "",
    // PostHog project API key (starts with phc_). Empty turns it off.
    posthogKey: process.env.OC_SITE_POSTHOG_KEY ?? "",
    // PostHog EU Cloud keeps the data in the EU.
    posthogHost: "https://eu.i.posthog.com",
  },
};

// Vercel Web Analytics and Speed Insights: cookieless, aggregate counts, free on the Hobby plan.
// On by default for Vercel production builds; set OC_SITE_VERCEL_INSIGHTS=0 to turn them off.
export function vercelInsightsEnabled() {
  if (process.env.OC_SITE_VERCEL_INSIGHTS === "0") return false;
  return process.env.OC_SITE_VERCEL_INSIGHTS === "1" || process.env.VERCEL_ENV === "production";
}

export function analyticsEnabled() {
  const { googleAnalyticsId, posthogKey } = site.analytics;
  return Boolean((googleAnalyticsId || posthogKey) && site.operator.name && site.operator.email);
}
