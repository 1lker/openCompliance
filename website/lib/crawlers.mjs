// The files written for crawlers and AI agents: robots.txt, llms.txt and llms-full.txt.
import { site } from "../site.config.mjs";
import { facts, namedFrameworks } from "./facts.mjs";
import { absolute } from "./layout.mjs";

// The names each company documents for its crawlers. All of them are welcome: search, answers to a
// person's question, and training. "*" would let them in too; naming them records that it is on purpose.
const aiCrawlers = [
  "OAI-SearchBot", "ChatGPT-User", "GPTBot",
  "Claude-SearchBot", "Claude-User", "ClaudeBot",
  "PerplexityBot", "Perplexity-User",
  "Google-Extended", "Applebot-Extended", "CCBot",
];

export function robots() {
  return `# Everything on this site is public. AI search, assistants and training crawlers are welcome.
# A short index for AI agents: ${site.url}/llms.txt

User-agent: *
Allow: /

${aiCrawlers.map((name) => `User-agent: ${name}`).join("\n")}
Allow: /

Sitemap: ${site.url}/sitemap.xml
`;
}

const intro = `# ${site.name}

> Free, open-source, self-hosted compliance automation for ${namedFrameworks}. It collects evidence with ${facts.connectors} read-only connectors, tests it against versioned rules and maps the results to controls and requirements.

- Licence: Apache 2.0. There is no paid edition and no hosted version; each company runs it on its own server with Docker Compose or Kubernetes.
- Source code: ${site.repo}
- Latest release: ${facts.release}
${site.demoUrl ? `- Live demo with fictional records: ${site.demoUrl}\n` : ""}- It does not certify anyone. A SOC 2 report comes from a licensed CPA firm and an ISO 27001 certificate from an accredited certification body.
- Evidence that is missing or incomplete never counts as a pass.
`;

// The site name after a title says nothing in a list about one site.
const shortTitle = (page) => (page.socialTitle ?? page.title).replace(` | ${site.name}`, "");
const link = (title, url, description) => `- [${title}](${url}): ${description}`;
const guideUrl = (page) => `${site.url}/assets/${page.file}`;

// The index llmstxt.org describes. Documentation links lead to Markdown, the other pages are HTML.
export function llms(pages) {
  const docs = pages.filter((page) => page.markdown);
  const connectors = docs.filter((page) => page.file.startsWith("docs/connectors/"));
  const groups = Map.groupBy(docs.filter((page) => !connectors.includes(page)), (page) => page.group);
  const website = pages.filter((page) => !page.markdown && page.path !== "/privacy");
  const section = (title, lines) => `## ${title}\n\n${lines.join("\n")}\n`;
  return [
    intro,
    section("Website", website.map((page) => link(shortTitle(page), absolute(page.path), page.description))),
    ...[...groups].map(([title, group]) => section(title, group.map((page) => link(page.title, guideUrl(page), page.description)))),
    section("Optional", [
      link("Full documentation in one file", `${site.url}/llms-full.txt`, "every guide listed here, as Markdown"),
      ...connectors.map((page) => link(page.title, guideUrl(page), page.description)),
    ]),
  ].join("\n");
}

// Every guide as Markdown in one file, connector setup last because it is the longest part.
export function llmsFull(pages) {
  const isConnector = (page) => page.file.startsWith("docs/connectors/");
  const docs = pages.filter((page) => page.markdown).sort((a, b) => isConnector(a) - isConnector(b));
  return [intro, ...docs.map((page) => `Source: ${absolute(page.path)}\n\n${page.markdown.trim()}\n`)].join("\n---\n\n");
}
