import { attribute, descendants, readParts, relationshipId, relationships, UnreadableFileError, xml } from "../ui/preview/officeFiles";

/**
 * What a Word file holds that its draft does not, or not as the file shows it. The server turns the file into Markdown
 * and says nothing about the rest, so the file is looked through here. Keep it in step with what
 * `policies/import/docx.rs` leaves out.
 */
export type WordLoss =
  | "pictures" | "text_boxes" | "footnotes" | "headers" | "comments" | "tracked" | "tables" | "symbols" | "raised" | "equations"
  | "struck_word" | "hidden_word" | "unchecked";

/** Content the draft leaves out with everything in it, and which the file does not show as its text either. */
const REMOVED = new Set(["del", "moveFrom", "pPrChange", "rPrChange"]);
/** Drawn or embedded content, of which the draft holds nothing. */
const DRAWN = new Set(["drawing", "pict", "object"]);
const PICTURE = new Set(["blip", "imagedata", "chart", "relIds", "OLEObject"]);
/** Another file whose text Word shows in this one. */
const INCLUDED_FILES = new Set(["altChunk", "subDoc"]);

/** Whether a setting such as `strike` is on: it is when it names no value. */
function isOn(setting: Element): boolean {
  return !["0", "false", "off", "none"].includes(attribute(setting, "val") ?? "");
}

function hasLetters(node: Element | Document): boolean {
  return descendants(node, "t").some((text) => /[\p{L}\p{N}]/u.test(text.textContent ?? ""));
}

function lookThrough(node: Element, found: Set<WordLoss>): void {
  for (const child of Array.from(node.children)) {
    const name = child.localName;
    if (["ins", "del", "moveFrom", "moveTo"].includes(name)) found.add("tracked");
    if (REMOVED.has(name)) continue;
    if (DRAWN.has(name)) {
      const boxes = descendants(child, "txbxContent").filter(hasLetters);
      if (boxes.length > 0) found.add("text_boxes");
      // A drawn rule across the page says nothing.
      const isRule = descendants(child, "rect").some((shape) => attribute(shape, "hr") !== null);
      if (Array.from(child.getElementsByTagName("*")).some(({ localName }) => PICTURE.has(localName)) || (boxes.length === 0 && !isRule)) {
        found.add("pictures");
      }
      continue;
    }
    if (INCLUDED_FILES.has(name)) found.add("pictures");
    else if (name === "footnoteReference" || name === "endnoteReference") found.add("footnotes");
    else if (name === "commentReference") found.add("comments");
    else if (name === "sym" || name === "symEx" || (name === "checkBox" && child.parentElement?.localName === "ffData")) found.add("symbols");
    else if (name === "oMath") found.add("equations");
    else if (name === "tbl" && child.parentElement?.closest("*|tc")) found.add("tables");
    else if (name === "vMerge" || name === "hMerge" || (name === "gridSpan" && Number(attribute(child, "val")) > 1)) found.add("tables");
    else if (name === "r") lookAtRun(child, found);
    lookThrough(child, found);
  }
}

/** Settings of a run that change what its text says, and that the draft does not keep. */
function lookAtRun(run: Element, found: Set<WordLoss>): void {
  const properties = Array.from(run.children).find((child) => child.localName === "rPr");
  if (!properties || !hasLetters(run)) return;
  for (const setting of Array.from(properties.children)) {
    if ((setting.localName === "strike" || setting.localName === "dstrike") && isOn(setting)) found.add("struck_word");
    if (setting.localName === "vanish" && isOn(setting)) found.add("hidden_word");
    if (setting.localName === "vertAlign" && attribute(setting, "val") !== "baseline") found.add("raised");
  }
}

/** The kinds of content of a Word file that its draft does not hold as the file shows them. */
export function wordLosses(bytes: ArrayBuffer): WordLoss[] {
  const file = new Uint8Array(bytes);
  const isXml = (name: string) => /\.(?:xml|rels)$/iu.test(name);
  const parts = readParts(file, isXml);
  const packaged = xml(parts, "_rels/.rels");
  const main = (packaged ? descendants(packaged, "Relationship") : [])
    .find((relation) => relation.getAttribute("Type")?.endsWith("/officeDocument"))?.getAttribute("Target")?.replace(/^\//u, "") ?? "word/document.xml";
  const document = xml(parts, main);
  const body = document ? descendants(document, "body")[0] : undefined;
  if (!document || !body) throw new UnreadableFileError("The document body is missing");
  const found = new Set<WordLoss>();
  lookThrough(body, found);

  const [, folder, name] = /^(.*\/)?([^/]*)$/u.exec(main)!;
  const targets = relationships(parts, `${folder ?? ""}_rels/${name}.rels`, folder ?? "");
  for (const reference of [...descendants(body, "headerReference"), ...descendants(body, "footerReference")]) {
    const part = xml(parts, targets.get(relationshipId(reference) ?? "") ?? "");
    if (!part) continue;
    // A page number alone is no loss.
    const hasWords = descendants(part, "t").some((text) => /\p{L}/u.test(text.textContent ?? ""));
    if (hasWords || [...DRAWN].some((drawn) => descendants(part, drawn).length > 0)) found.add("headers");
  }
  return [...found];
}
