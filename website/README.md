# Website

The public website for Open Compliance, served at [secoa.ai](https://secoa.ai): a landing page and plain-language guides to SOC 2, ISO 27001, GDPR, HIPAA, AI compliance, NIS2, DORA, NIST CSF and KVKK.

It is static HTML built by a small Node script with build-time Markdown dependencies.

```sh
npm ci --prefix website --ignore-scripts
node website/build.mjs   # writes website/dist
node website/check.mjs   # titles, descriptions, headings, links, images, sitemap
```

Preview `website/dist` with any static server that maps `/soc-2` to `soc-2.html`, for example `npx serve website/dist`.

## Layout

| Path | Holds |
| --- | --- |
| `site.config.mjs` | Site address, repository, demo link, privacy contact and analytics keys |
| `pages/*.mjs` | One page each. Framework guides use `lib/article.mjs` |
| `lib/` | Page layout, shared pieces, the framework list, and the owners' logos copied from the app |
| `assets/` | Stylesheets, scripts, Inter and Schibsted Grotesk fonts (SIL Open Font License) and screenshots |
| `public/` | Files copied as they are: icons, social card, web manifest |
| `scripts/images.py` | Turns the app screenshots in `docs/images` into WebP files and crops, and writes `favicon.ico` |
| `scripts/images.mjs` | Renders the social card, GitHub social preview and icons with Playwright |
| `vercel.json` | Build command, clean URLs, redirects, security headers and caching |

The build also writes `sitemap.xml`, `robots.txt`, `llms.txt`, `llms-full.txt` and `.well-known/security.txt`.

- `sitemap.xml` dates a page by its `updated` value, or by the last commit to its source. On a shallow clone the build fetches the history first; without it, the page has no date.
- `robots.txt` names the AI crawlers the site welcomes (`lib/crawlers.mjs`).
- `llms.txt` lists every page for AI agents and links the guides as Markdown. `llms-full.txt` holds all guides in one file. On Vercel, a client that sends `Accept: text/markdown` for a guide gets the Markdown too.
- A guide's description is its own opening sentences, so start a guide by saying what it is about.

Build markup with the `markup` template tag from `lib/html.mjs`. It escapes every value it interpolates, so a name, label or number can never become a tag; the result of another `markup` template, an icon or a screenshot goes in as it is. A field written as HTML on purpose (a guide's `lead`, `sections[].html`, a FAQ answer) passes through `raw()` in `lib/`, and only text written in this repository may.

## Documentation

Edit Markdown in `docs/` with one level-one heading per file. Register each page in the ordered groups in `website/lib/docs.mjs`. The build renders the sidebar, section links, search index, Markdown downloads and sitemap from these sources. Relative links to registered documents stay on the site. Reference screenshots with a relative path such as `images/home.png`. The build includes only referenced PNG and GIF files from `docs/images/`. Other repository paths open on GitHub.

Keep internal plans, design notes and contributor instructions out of the groups. Search runs in the browser against the local `/assets/search.json` index, including command examples. Reading and navigation work with JavaScript disabled.

The documentation interface uses `apps/web/src/i18n/{en,tr}/docs.json`. Set `OC_DOCS_LANG=tr` at build time for Turkish navigation and search controls. The Markdown stays in its original language.

## Writing a guide

Keep guides accurate, plain and useful on their own: a reader who never installs Open Compliance should still learn what the framework asks for. Link the official source, say when something is general information and not legal advice, and update `updated` when you review a page. Do not reproduce copyrighted standard text. `check.mjs` fails the build on a missing or duplicate title or description, more than one `h1`, a broken internal link, an image without alt text or size, or an inline `style` (the content security policy blocks it).

## GitHub Pages

The GitHub Pages workflow publishes the checked site on pushes that change website inputs on `main` in the upstream repository. It skips the build and deployment until Pages uses GitHub Actions. In Settings → Pages, select **GitHub Actions** as the source, then run the workflow on `main` for the first deployment. The workflow reads the base path from Pages, including after a custom domain is configured. Canonical addresses, the sitemap and social cards still name secoa.ai, so search engines treat this copy as the same site and not as a second one.

To reproduce the project site with a plain directory-index server, build and check with the same environment, then mount `website/dist/` at `/openCompliance/`.

```sh
export OC_SITE_OFFLINE=1 OC_SITE_BASE_PATH=/openCompliance
node website/build.mjs
node website/check.mjs
```

An empty `OC_SITE_BASE_PATH` selects directory indexes at the domain root. Leave the variable unset for Vercel’s clean URLs.

## Analytics and consent

Analytics stay off unless the operator's name and privacy contact and at least one analytics key are set, in `site.config.mjs` or as environment variables in the Vercel project:

| Variable | Value |
| --- | --- |
| `OC_SITE_OPERATOR_NAME` | Who runs the site, shown in the privacy notice |
| `OC_SITE_OPERATOR_EMAIL` | Privacy contact |
| `OC_SITE_GA_ID` | Google Analytics 4 measurement ID (`G-…`) |
| `OC_SITE_POSTHOG_KEY` | PostHog project API key (`phc_…`), EU Cloud |
| `OC_SITE_DEMO_URL` | Public demo address, shown as a button when set |
| `OC_SITE_VERCEL_INSIGHTS` | `0` turns off Vercel Web Analytics and Speed Insights (cookieless, on by default in Vercel production builds; enable both in the Vercel project) |

With GA4 or PostHog on, the site shows a consent banner and loads neither until the visitor accepts (the cookieless Vercel scripts need no consent). Declining removes analytics cookies. The privacy notice at `/privacy` describes exactly what is loaded. The self-hosted app never contains analytics.

## Deploying on Vercel

Create a Vercel project from this repository with **Root Directory** `website` and framework preset **Other**; `vercel.json` sets the rest. Add `secoa.ai` and `www.secoa.ai` as domains (www redirects to the apex). Enable **Include source files outside of the Root Directory in the Build Step** so the build can read `../docs` and `../apps/web/src/i18n`. The Website workflow checks changes to either directory and calls the configured Vercel deploy hook on main.
