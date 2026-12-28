import { analyticsEnabled, site, vercelInsightsEnabled } from "../site.config.mjs";
import { markup } from "../lib/html.mjs";

// Vercel Web Analytics and Speed Insights set no cookies and store nothing on your device,
// so they run without the consent banner (legitimate interest), like the server logs.
const vercelStats = () =>
  vercelInsightsEnabled()
    ? markup`<p>We also use Vercel Web Analytics and Vercel Speed Insights to count page views and measure how fast pages load. They set no cookies, store nothing on your device and do not track you across sites: a visit is recognised only by a hash of the request that is discarded after 24 hours, and we see aggregate numbers only (legal basis: our legitimate interest in knowing which pages help people). See <a href="https://vercel.com/docs/analytics/privacy-policy">Vercel's analytics privacy notes</a>.</p>`
    : "";

function body() {
  if (!analyticsEnabled()) {
    return markup`<p>This website sets no cookies and runs no tracking. It is a set of static pages.</p>
<p>The hosting provider, Vercel, processes the technical data any web server needs to deliver a page, such as your IP address and browser, and keeps short-lived logs for security and operations. See <a href="https://vercel.com/legal/privacy-notice">Vercel's privacy policy</a>.</p>
${vercelStats()}
<p>Links to GitHub take you to GitHub's own site and privacy terms.</p>
<p>The Open Compliance software itself is self-hosted: when you install it, your data stays on your own server and is never sent to us.</p>`;
  }
  const { name, email } = site.operator;
  const ga = site.analytics.googleAnalyticsId;
  const ph = site.analytics.posthogKey;
  return markup`<h2>Who is responsible</h2>
<p>This website is run by ${name}. Contact: <a href="mailto:${email}">${email}</a>.</p>

<h2>What we collect without your consent</h2>
<p>No cookies and nothing that identifies you. The hosting provider, Vercel, processes technical data such as your IP address and browser to deliver the pages and keeps short-lived logs for security and operations (legal basis: our legitimate interest in running a secure website). See <a href="https://vercel.com/legal/privacy-notice">Vercel's privacy policy</a>.</p>
${vercelStats()}

<h2>Analytics, only with your consent</h2>
<p>If you click Accept in the cookie banner, we load the analytics listed below to count visits and see which pages help people. If you click Decline, or do nothing, none of them is loaded and no analytics cookie is set. Legal basis: your consent (GDPR Article 6(1)(a); KVKK Article 5(1)). Your browser keeps your choice, Accept or Decline, with its date in local storage (<code>oc-consent</code>), so that we ask again only after six months. You can change your choice at any time with <button type="button" class="link-button" data-consent-open>Cookie settings</button>.</p>
<ul>
${ga && markup`<li><strong>Google Analytics 4</strong> (Google Ireland Limited / Google LLC): pages viewed, referrer, approximate location, device and browser. Cookies: <code>_ga</code>, <code>_ga_*</code>, kept for up to 2 years. Advertising features and ad personalisation are turned off. Data may be transferred to the United States under the EU-US Data Privacy Framework. <a href="https://policies.google.com/privacy">Google's privacy policy</a>.</li>`}
${ph && markup`<li><strong>PostHog</strong> (PostHog Inc., EU Cloud hosted in Frankfurt): pages viewed, referrer, device and browser. Storage: a <code>ph_*</code> cookie and local storage entry, kept for up to 1 year. Session recording is turned off. <a href="https://posthog.com/privacy">PostHog's privacy policy</a>.</li>`}
</ul>
<p>We use the results only in aggregate to improve the site. We do not sell data or use it for advertising.</p>

<h2>Your rights</h2>
<p>You can ask for access to, correction or deletion of personal data about you, object to or restrict processing, and withdraw consent at any time without affecting earlier processing. Write to <a href="mailto:${email}">${email}</a>. You can also complain to your data protection authority, or in Türkiye to the Personal Data Protection Authority (KVKK).</p>

<h2>The Open Compliance software</h2>
<p>This notice covers this website only. Open Compliance is self-hosted: when you install it, your evidence and personal data stay on your own server and are never sent to us. The software contains no analytics.</p>`;
}

export default {
  path: "/privacy",
  title: "Privacy notice | Open Compliance",
  description: "How the Open Compliance website handles your data: no analytics cookies without your consent, and the self-hosted software never sends your data to us.",
  body: markup`
<section class="page-head">
  <div class="wrap">
    <h1>Privacy notice</h1>
    <p class="lead">Short version: no analytics cookies without your consent, and the software never sends your data to us.</p>
  </div>
</section>
<section class="wrap prose os-body">
${body()}
<p class="source-note">Last updated 25 December 2026.</p>
</section>
`,
};
