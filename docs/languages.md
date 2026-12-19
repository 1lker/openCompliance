# Languages

The interface ships in nine languages: English, Turkish, German, French, Spanish, Italian, Brazilian Portuguese, Dutch and Japanese. English and Turkish are complete. The other seven are still catching up, and a text that has no translation yet appears in English.

Records you write, such as control wording, policy text and comments, stay in the language you wrote them in.

## Languages of the public Trust Center

Visitors of your public Trust Center choose their own language from the globe menu in its top bar. The page opens in the language of the visitor's browser, remembers a choice in that browser, and a link can ask for a language with `?lang=`, such as `/trust/acme?lang=de`. The choice never changes a member's interface language. A browser that asks for Traditional Chinese is not given Simplified Chinese: the page opens in the visitor's next language, or in English.

The public pages are translated into fourteen languages: the nine above, and Simplified Chinese, Korean, Polish, Indonesian and Ukrainian. Those five cover the public pages only (`apps/web/src/visitor-languages.json`, with `trust-visitor.json` and `trust-center.json` under `apps/web/src/i18n/<code>/`), so Settings does not offer them. The text you write yourself, such as your summary, document titles and answers, is shown as you wrote it.

## Choose your language

Open **Settings** and find **Interface language** under your account. Pick a language, or leave it on **Auto**.

- A language you pick is saved to your account and applies on every device you sign in on.
- **Auto** follows your browser's language. When the browser's language is not one of the nine, the workspace default applies.

Dates and numbers follow the language you see. The sample under the picker shows the format.

## Set the workspace default

A workspace administrator sets **Default language** in **Settings** under the workspace. It applies to every member who keeps **Auto** and whose browser asks for a language the interface does not ship in. It never overrides a language a member picked.

## Add or improve a translation

Translations live in `apps/web/src/i18n`:

| Path | Holds |
| --- | --- |
| `en.json` and `en/*.json` | The English text. Every key starts here. |
| `<code>.json` and `<code>/*.json` | One language's translations, under the same file names and keys. |
| `apps/web/src/languages.json` | The language codes and the names the picker shows. The server reads the same file to accept a saved language. |
| `docs/translation/<code>.md` | The glossary for one language: tone, and the agreed word for each compliance term. |

To improve a language, edit its files and keep the keys as they are. Follow its glossary, so a control, a check and an evidence request have the same name on every screen. Keep product, connector, framework and standard names, API identifiers and paths unchanged. Plural forms use the `_one` and `_other` key endings.

To add a language:

1. Add its code and its own name to `apps/web/src/languages.json`. Use a code browsers send, such as `pl` or `pt-BR`.
2. Create `apps/web/src/i18n/<code>.json`. The picker lists a language only when this file exists.
3. Add `apps/web/src/i18n/<code>/<namespace>.json` files as you translate each area. You do not need all of them to start.
4. Write `docs/translation/<code>.md` with the tone and the terms you chose.
5. Run the coverage report and open a pull request.

```sh
pnpm --dir apps/web i18n:missing
```

The report prints how many keys each language covers and lists the missing ones.

## How missing text falls back

A key that a language does not have, or has as an empty text, is shown in English. Nothing else changes: the rest of the screen stays in the chosen language. This lets a language ship before it is complete.

English and Turkish may not have gaps. The checks fail when either of them misses a key. For the other languages the report is information only.

Interface text is never written into a component. `pnpm --dir apps/web i18n:missing --check`, which the checks run, fails on wording in JSX text and in label, title, hint, tooltip and similar attributes on every screen, and in `src/ui` also on a state's label, a default label and a `*_LABEL` constant. Put the words in the catalogues and read them with `t()`; only the product's name stays as it is.
