import { Extension, getSchema, Node as DocumentNode, type JSONContent } from "@tiptap/core";
import { TableKit } from "@tiptap/extension-table";
import { MarkdownManager } from "@tiptap/markdown";
import type { Node } from "@tiptap/pm/model";
import { Plugin } from "@tiptap/pm/state";
import StarterKit from "@tiptap/starter-kit";
import { markdownSections } from "./markdownSource";
import { pictureNamed, readPicture, withoutPictures } from "./pictureAddress";

export function safeLink(href: string) {
  return /^(https?:\/\/|mailto:)\S+$/i.test(href);
}

// Browsers can insert a paragraph per line in one plain-text input event.
// Preserve blank lines once, instead of adding a second gap between each pair.
const multilineInput = Extension.create({
  name: "multilineInput",
  addProseMirrorPlugins() {
    return [new Plugin({
      appendTransaction(transactions, before, after) {
        if (before.doc.content.size !== 2 || after.doc.childCount < 3 ||
          transactions.some(tr => tr.getMeta("uiEvent") || tr.getMeta("addToHistory") === false)) return null;
        const blocks = after.doc.content.content;
        if (!blocks.every(block => block.type.name === "paragraph" &&
          block.content.content.every(node => node.isText && !node.marks.length))) return null;
        const lines = blocks.map(block => block.textContent);
        if (!lines.includes("") || !lines[0] || !lines.at(-1)) return null;
        const text = lines.join("\n");
        const parsed = openMarkdown(text);
        if (!parsed) return null;
        const doc = after.schema.nodeFromJSON(parsed);
        if (doc.textContent !== after.doc.textContent || doc.eq(after.doc)) return null;
        return after.tr.replaceWith(0, after.doc.content.size, doc.content);
      },
    })];
  },
});

/** A picture kept with the policy, in a paragraph of its own. It can be moved and deleted, not changed. */
const picture = DocumentNode.create({
  name: "picture",
  group: "block",
  atom: true,
  draggable: true,
  addAttributes: () => ({ address: { default: "" }, description: { default: "" } }),
  parseHTML: () => [{
    tag: "img[data-picture]",
    getAttrs: (element) => {
      const address = element.getAttribute("data-picture") ?? "";
      return pictureNamed(address) ? { address, description: element.getAttribute("alt") ?? "" } : false;
    },
  }],
  renderHTML({ node }) {
    const { address, description } = node.attrs as { address: string; description: string };
    const named = pictureNamed(address);
    return ["img", {
      class: "oc-text-picture", "data-picture": address, alt: description, width: named?.width, height: named?.height,
    }];
  },
  addNodeView: () => ({ node, HTMLAttributes }) => {
    const { address, description } = node.attrs as { address: string; description: string };
    const named = pictureNamed(address);
    const dom = document.createElement("img");
    Object.entries({ ...HTMLAttributes, class: "oc-text-picture", "data-picture": address, alt: description, width: named?.width, height: named?.height })
      .forEach(([name, value]) => { if (value !== undefined) dom.setAttribute(name, String(value)); });
    const reading = new AbortController();
    if (named) {
      readPicture(named.digest, reading.signal).then((shown) => {
        if (reading.signal.aborted) URL.revokeObjectURL(shown);
        else dom.src = shown;
      }).catch(() => undefined); // The description shows in its place.
    }
    return { dom, destroy: () => { reading.abort(); URL.revokeObjectURL(dom.src); } };
  },
  markdownTokenName: "image",
  parseMarkdown: (token, helpers) => helpers.createNode("picture", { address: token.href, description: token.text }),
  renderMarkdown: ({ attrs }) => `![${attrs?.description}](${attrs?.address})`,
});

export const extensions = [
  multilineInput,
  picture,
  StarterKit.configure({
    underline: false,
    link: { openOnClick: false, autolink: false, isAllowedUri: safeLink },
    trailingNode: false,
  }),
  TableKit.configure({ table: { renderWrapper: true } }),
];

const markdown = new MarkdownManager({ extensions, markedOptions: { breaks: true } });
const schema = getSchema(extensions);

// Use the same numbered sections as the policy reader. An isolated "2. Scope"
// otherwise opens as a one-item list and renumbers itself when edited.
function sections(source: string) {
  const lines = source.split("\n");
  for (const { line, level, label } of markdownSections(source)) {
    if (!lines[line - 1]?.trimStart().startsWith("#")) lines[line - 1] = `${"#".repeat(level)} ${label}`;
  }
  return lines.join("\n");
}

function parse(source: string) {
  // Never hand embedded HTML to a DOM parser. Images from elsewhere, reference
  // definitions and task checkboxes also have no lossless counterpart in this schema.
  if (/<\/?[a-z!][^>]*>|!\[|^\s*\[.+?\]:|^\s*[-+*] \[[ xX]\]/im.test(withoutPictures(source))) return null;
  const doc = schema.nodeFromJSON(markdown.parse(source));
  doc.check();
  let unsupported = false;
  doc.descendants((node, _position, parent) => {
    // A number without text has nothing to keep: it is left out of the saved text, and a policy that already
    // holds one opens as plain text, so its other numbers never change.
    if (parent?.type.name === "orderedList" && node.childCount === 1 && isEmptyParagraph(node.firstChild)) unsupported = true;
    if (node.marks.some(mark => mark.type.name === "link" && !safeLink(mark.attrs.href))) unsupported = true;
  });
  return unsupported ? null : doc;
}

// Compare the source before accepting an import. Allow Markdown spelling
// changes (escapes, bullet markers, table padding), but keep punctuation,
// symbols and cell boundaries. A parser may silently discard a surplus cell.
function comparable(source: string) {
  // Unescape "&amp;" last, so "&amp;lt;" stays the text "&lt;" and never compares equal to "<".
  return source.replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/\\([\\`*_\[\]~|])/g, "$1")
    .replace(/^([ \t]*)[+*] /gm, "$1- ")
    .replace(/(\|\s*:?)---+(?=:?\s*\|)/g, "$1---")
    .replace(/\[(https?:\/\/[^\]\s]+)\]\(\1\)/g, "$1")
    .replace(/\\\n/g, "\n").replace(/\s+/g, "");
}

export function openMarkdown(value: string): JSONContent | null {
  if (!value) return { type: "doc", content: [{ type: "paragraph" }] };
  try {
    const source = sections(value);
    const doc = parse(source);
    if (!doc) return null;
    if (comparable(source) !== comparable(markdown.serialize(doc.toJSON()))) return null;
    return doc.toJSON();
  } catch {
    return null;
  }
}

// Markdown has no spelling for a heading or a list item without text. One stands in the document from the moment
// somebody picks the style until they type, so the saved text leaves it out and the editor keeps it.
const EMPTY_WITHOUT_TEXT = new Set(["heading", "listItem", "bulletList", "orderedList", "blockquote"]);

function isEmptyParagraph(node: Node | null) {
  return node?.type.name === "paragraph" && !node.content.size;
}

function withoutEmptyBlocks(node: Node): Node {
  const kept: Node[] = [];
  node.forEach(child => {
    const next = child.isTextblock || child.isLeaf ? child : withoutEmptyBlocks(child);
    const isEmpty = !next.childCount || (next.childCount === 1 && isEmptyParagraph(next.firstChild));
    if (!isEmpty || !EMPTY_WITHOUT_TEXT.has(next.type.name)) kept.push(next);
  });
  // A table cell left with nothing keeps the empty paragraph it needs; an emptied list stays empty, to be left out.
  const filled = EMPTY_WITHOUT_TEXT.has(node.type.name) ? null : node.type.createAndFill(node.attrs, kept, node.marks);
  return filled ?? node.type.create(node.attrs, kept, node.marks);
}

function serialize(doc: Node, value: string) {
  try {
    const source = markdown.serialize(doc.toJSON())
      .replace(/\[(https?:\/\/[^\]\s]+)\]\(\1\)/g, (link, url) => value.includes(link) ? link : url)
      .replace(/\\(\[[^\n\]]*?)\\\]/g, "$1]");
    const parsed = parse(source);
    return parsed && doc.eq(doc.type.schema.nodeFromJSON(parsed.toJSON())) ? source : null;
  } catch {
    // An empty quote reads back as a document the schema refuses.
    return null;
  }
}

function isBlank(doc: Node) {
  return !doc.childCount || (doc.childCount === 1 && isEmptyParagraph(doc.firstChild));
}

// Keep the original source on open and undo. For edits, require equivalent
// ProseMirror trees before allowing a save, including marks and table cells.
export function writeMarkdown(doc: Node, original: JSONContent, value: string) {
  try {
    if (doc.eq(doc.type.schema.nodeFromJSON(original))) return value;
    const written = withoutEmptyBlocks(doc);
    if (isBlank(written)) return "";
    return serialize(doc, value) ?? serialize(written, value);
  } catch {
    return null;
  }
}
