// Pages serves directory indexes, including when a custom domain has an empty
// base path. The existing Vercel build uses clean URLs backed by .html files.
export const directories = process.env.OC_SITE_BASE_PATH !== undefined;
export const basePath = (process.env.OC_SITE_BASE_PATH ?? "").replace(/\/$/, "");
if (!/^(?:\/[\w.-]+)*$/.test(basePath)) throw new Error("Invalid site base path");

export function route(path) {
  if (!directories) return path;
  const [name, suffix = ""] = path.split(/([?#].*)/);
  return name + (/\/[^/.]+$/.test(name) ? "/" : "") + suffix;
}

export function outputFile(path) {
  if (path === "/") return "index.html";
  return path.slice(1) + (directories ? "/index.html" : ".html");
}

// Templates and Markdown use root-relative URLs. Mount only URL attributes
// in rendered tags, leaving examples, external links and fragment IDs alone.
export function mount(html) {
  if (!directories) return String(html);
  return String(html).replace(/<[a-z][^>]*>/gi, (tag) =>
    tag.replace(/(\s(?:href|src|data-source)=")(\/(?!\/)[^"]*)"/g,
      (_, prefix, path) => prefix + basePath + route(path) + '"')
      .replace(/\ssrcset="([^"]*)"/g, (_, candidates) =>
        ` srcset="${candidates.replace(/(^|,\s*)\/(?!\/)/g, `$1${basePath}/`)}"`));
}
