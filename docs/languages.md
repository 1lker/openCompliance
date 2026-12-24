# Languages

The interface ships in nine languages: English, Turkish, German, French, Spanish, Italian, Brazilian Portuguese, Dutch and Japanese. Every one of them is complete: the checks fail when a language misses a key that English has.

Records you write, such as control wording, policy text and comments, stay in the language you wrote them in. The starter policy templates are in English and Turkish ([Policies and acknowledgements](policies.md#draft-a-policy)).

## Languages of the public Trust Center

Visitors of your public Trust Center choose their own language from the globe menu in its top bar. The page opens in the language of the visitor's browser, remembers a choice in that browser, and a link can ask for a language with `?lang=`, such as `/trust/acme?lang=de`. The choice never changes a member's interface language. A browser that asks for Traditional Chinese is not given Simplified Chinese: the page opens in the visitor's next language, or in English.

The public pages are translated into fourteen languages: the nine above, and Simplified Chinese, Korean, Polish, Indonesian and Ukrainian. Those five cover the public pages only (`apps/web/src/visitor-languages.json`, with `trust-visitor.json` and `trust-center.json` under `apps/web/src/i18n/<code>/`), so Settings does not offer them. The text you write yourself, such as your summary, document titles and answers, is shown as you wrote it.

A visitor who subscribes to your updates gets the confirmation and update emails in the language the page was in, when it is one of the nine, and otherwise in English. The update itself is sent as you wrote it.

## Choose your language

Open **Settings** and find **Interface language** under your account. Pick a language, or leave it on **Auto**.

- A language you pick is saved to your account and applies on every device you sign in on.
- **Auto** follows your browser's language. When the browser's language is not one of the nine, the workspace default applies.

Dates and numbers follow the language you see. The sample under the picker shows the format.

## Set the workspace default

A workspace administrator sets **Default language** in **Settings** under the workspace. It applies to every member who keeps **Auto** and whose browser asks for a language the interface does not ship in. It never overrides a language a member picked.

## The language of emails about an account

Invitation, sign-in link, password reset and changed address emails come in the language the member picked, and in the workspace default while the member keeps **Auto**. A company that registers gets its emails in the language of the registration page, and that becomes the default language of its new workspace.

## The language of notification emails

Digests, notifications as they happen and the test email come in the same language as the emails about an account. What people wrote, such as titles and names, stays as it is. An update that waited for a digest before the server was updated goes out in English. Slack, Microsoft Teams and webhook messages are always in English, because everyone in a channel reads the same message.

## Add or improve a translation

Translations live in `apps/web/src/i18n`:

| Path | Holds |
| --- | --- |
| `en.json` and `en/*.json` | The English text. Every key starts here. |
| `<code>.json` and `<code>/*.json` | One language's translations, under the same file names and keys. |
| `apps/web/src/languages.json` | The language codes and the names the picker shows. The server reads the same file to accept a saved language. |
| `apps/api/crates/core/src/account-mail.json` | The words of those emails, one entry per language code. A language without an entry gets them in English. |
| `apps/web/src/i18n/<code>/notices.json` | How each event is told, in the inbox and in emails. The server reads the same files. |
| `apps/api/crates/views/src/notifications/notice-mail.json` | The rest of the notification and digest emails, one entry per language code. |
| `docs/translation/<code>.md` | The glossary for one language: tone, and the agreed word for each compliance term. |

To improve a language, edit its files and keep the keys as they are. Follow its glossary, so a control, a check and an evidence request have the same name on every screen. Keep product, connector, framework and standard names, API identifiers and paths unchanged. Plural forms use the `_one` and `_other` key endings; French, Spanish, Italian and Brazilian Portuguese also keep a `_many` copy of `_other`.

To add a language:

1. Add `apps/web/src/i18n/<code>/<namespace>.json` files as you translate each area, under a code browsers send, such as `pl` or `pt-BR`. You can merge them a few at a time: a language that is not yet in `languages.json` is not offered in the app (Trust Center visitors may still see it if it is in `visitor-languages.json`) and never fails the checks.
2. Write `docs/translation/<code>.md` with the tone and the terms you chose.
3. Run the coverage report to see what is left: it prints the language's coverage, and `pnpm --dir apps/web i18n:missing --missing <code>` lists every key it still lacks.
4. When every namespace is translated, create `apps/web/src/i18n/<code>.json` and add the code and the language's own name to `apps/web/src/languages.json`. From then on the checks require the language to be complete.

```sh
pnpm --dir apps/web i18n:missing
```

The report prints how many keys each interface language covers and lists the missing ones, and any key English no longer has. It also prints a coverage line for each language that has files but is not an interface language, such as the visitor-only Trust Center languages; that line never fails the checks.

## How missing text falls back

A key that a language does not have, or has as an empty text, is shown in English. Nothing else changes: the rest of the screen stays in the chosen language. The checks keep this from happening in a shipped language: `pnpm --dir apps/web i18n:missing --check` fails when any language in `languages.json` misses a key or keeps one English has dropped. The `docs` namespace names the pages of the documentation site, which is published in English and Turkish only, so only Turkish must translate it.

Interface text is never written into a component. `pnpm --dir apps/web i18n:missing --check`, which the checks run, fails on wording in JSX text and in label, title, hint, tooltip and similar attributes on every screen, and in `src/ui` also on a state's label, a default label and a `*_LABEL` constant. Put the words in the catalogues and read them with `t()`; only the product's name stays as it is.

Some text comes from the server in English: the titles of the shipped tests, the entries the server adds to an incident's timeline, what a Slack test covered, and why a connector's settings were refused. The web app recognises the English wording and shows its translation: test titles in `<code>/test-titles.json`, keyed by the test's ID with hyphens for dots, and the other sentences in `src/incidents/timelineText.ts` and `src/connectors/serverText.ts`. When you add a test or change such wording on the server, change it there too; until then it is shown in English.
