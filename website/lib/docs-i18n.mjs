import { readFileSync } from "node:fs";

export const language = process.env.OC_DOCS_LANG === "tr" ? "tr" : "en";
const messages = JSON.parse(readFileSync(new URL(`../../apps/web/src/i18n/${language}/docs.json`, import.meta.url)));
export const t = (key) => messages[key];
