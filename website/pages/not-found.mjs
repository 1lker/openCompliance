import { markup } from "../lib/html.mjs";

export default {
  path: "/404",
  output: "404.html",
  noindex: true,
  sitemap: false,
  title: "Page not found | Open Compliance",
  description: "This page does not exist. Find SOC 2, ISO 27001, GDPR and AI compliance guides from the Open Compliance home page.",
  body: markup`
<section class="notfound">
  <div class="wrap">
    <h1>Page not found</h1>
    <p>The page you were looking for does not exist or has moved.</p>
    <div class="hero-actions"><a class="btn btn-primary" href="/">Go to the home page</a><a class="btn btn-ghost" href="/frameworks">Browse frameworks</a></div>
  </div>
</section>
`,
};
