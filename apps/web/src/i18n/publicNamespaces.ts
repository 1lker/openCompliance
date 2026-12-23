/** The namespace of a language's own file (`en.json`), which i18next uses when a call names none. */
export const ROOT_NAMESPACE = "translation";

/**
 * The catalogues the public Trust Center and its access links show. A visitor's browser reads only these, so a public
 * page, and every shared component it draws, must take its words from them. `vite.config.ts` packs them in one file
 * per language.
 */
export const PUBLIC_NAMESPACES: ReadonlySet<string> = new Set([
  ROOT_NAMESPACE, "common", "shell-home", "trust-center", "trust-visitor",
]);
