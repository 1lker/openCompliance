import { readFileSync } from "node:fs";
import { Transform } from "@tiptap/pm/transform";
import { expect, test } from "@playwright/test";
import { getSchema } from "@tiptap/core";
import { extensions, openMarkdown, writeMarkdown } from "../src/ui/forms/policyMarkdown";

test("editing one paragraph preserves the rest of a Markdown policy and its template tokens", () => {
  const schema = getSchema(extensions);
  for (const body of [
    "1. Purpose\n\n[Identity Provider Name] must be reviewed.\nRecord the result.",
    "## Owners\n\n- **@Ada**\n- *Reviewer*\n\n[Runbook](https://example.org/ops) and `auth_id`.",
    "| Scope | Owner |\n| --- | --- |\n| Accounts | Operations |",
    "1. Review\n2. Record",
  ]) {
    const source = "Policy\n\n" + body;
    const original = openMarkdown(source);
    expect(original, source).not.toBeNull();
    const doc = schema.nodeFromJSON(original!);
    expect(writeMarkdown(doc, original!, source)).toBe(source);
    const edited = new Transform(doc).replaceWith(1, 7, schema.text("Revised")).doc;
    const saved = writeMarkdown(edited, original!, source);
    expect(saved, source).not.toBeNull();
    if (body.includes("[Identity Provider Name]")) expect(saved).toContain("[Identity Provider Name]");
    expect(schema.nodeFromJSON(openMarkdown(saved!)!).eq(edited)).toBe(true);
    // A heading or list item picked but not typed in yet must not stop the save, nor lose a word.
    const emptyItem = schema.node("listItem", null, [schema.node("paragraph")]);
    for (const empty of [schema.node("heading", { level: 2 }), schema.node("bulletList", null, [emptyItem]),
      schema.node("orderedList", null, [emptyItem]), schema.node("blockquote", null, [schema.node("paragraph")])]) {
      const started = new Transform(edited).insert(edited.content.size, empty).doc;
      expect(writeMarkdown(started, original!, source), source).toBe(saved);
      expect(writeMarkdown(schema.node("doc", null, [empty]), openMarkdown("")!, "")).toBe("");
    }
  }
});

test("unsupported Markdown stays in source mode instead of losing content on import", () => {
  for (const source of ["![diagram](https://example.org/image.png)", "<details>Private</details>",
    "- [x] Reviewed", "| A | B |\n| --- | --- |\n| 1 | 2 | hidden |"]) {
    expect(openMarkdown(source)).toBeNull();
  }
});

test("shipped policy templates keep their content after editing and reopening", () => {
  const schema = getSchema(extensions);
  const templates: { id: string; content: string }[] = ["policy-templates.json", "tr.json"].flatMap(
    (file) => JSON.parse(readFileSync(`../api/policy-templates/${file}`, "utf8")).templates,
  );
  for (const { id, content } of templates) {
    const original = openMarkdown(content);
    expect(original, id).not.toBeNull();
    const doc = schema.nodeFromJSON(original!);
    const edited = new Transform(doc).insert(1, schema.text("Edited ")).doc;
    const saved = writeMarkdown(edited, original!, content);
    expect(saved, id).not.toBeNull();
    expect(schema.nodeFromJSON(openMarkdown(saved!)!).eq(edited), id).toBe(true);
  }
});
