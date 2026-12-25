import { attribute, descendants, readParts, relationshipId, relationships, UnreadableFileError, xml } from "../ui/preview/officeFiles";

/**
 * What a Word file holds that its draft does not, or not as the file shows it. The server turns the file into Markdown
 * and says of the rest only how many pictures it left out, so the file is looked through here. Keep it in step with what
 * `policies/docx.rs` in the parsers crate leaves out.
 */
export type WordLoss =
  | "pictures" | "text_boxes" | "footnotes" | "headers" | "comments" | "tracked" | "tables" | "symbols" | "numbers" | "raised" | "equations"
  | "struck_word" | "hidden_word" | "unchecked";

/** Content the draft leaves out with everything in it, and which the file does not show as its text either. */
const REMOVED = new Set(["del", "moveFrom", "pPrChange", "rPrChange"]);
/** Drawn or embedded content. Of these the draft holds single pictures only. */
const DRAWN = new Set(["drawing", "pict", "object"]);
const PICTURE = new Set(["blip", "imagedata", "chart", "relIds", "OLEObject"]);
/** Another file whose text Word shows in this one. */
const INCLUDED_FILES = new Set(["altChunk", "subDoc"]);

/** Whether a setting such as `strike` is on: it is when it names no value. */
function isOn(setting: Element, name = "val", unstated = true): boolean {
  const value = attribute(setting, name);
  return value === null ? unstated : !["0", "false", "off", "none"].includes(value);
}

function hasLetters(node: Element | Document): boolean {
  return descendants(node, "t").some((text) => /[\p{L}\p{N}]/u.test(text.textContent ?? ""));
}

function child(node: Element | undefined, localName: string): Element | undefined {
  return Array.from(node?.children ?? []).find((one) => one.localName === localName);
}

/** What the file's styles and lists say about the text that uses them. */
type Definitions = {
  /** The properties of a style and of those it is based on, nearest first. */
  propertiesOf: (style: string | null | undefined) => Element[];
  /** The style of a paragraph that names none. */
  defaultStyle: string | null;
  /** The lists whose numbers stand in a list style, where the server does not look. */
  styledLists: Set<string>;
};

function definitions(styles: Document | null, numbering: Document | null): Definitions {
  const byId = new Map((styles ? descendants(styles, "style") : []).map((style) => [attribute(style, "styleId"), style]));
  const propertiesOf = (id: string | null | undefined) => {
    const chain = new Set<Element>();
    for (let style = byId.get(id ?? null); style && !chain.has(style);) {
      chain.add(style);
      const base = child(style, "basedOn");
      style = base && byId.get(attribute(base, "val"));
    }
    return [...chain];
  };
  const linked = new Set((numbering ? descendants(numbering, "abstractNum") : [])
    .filter((list) => child(list, "numStyleLink")).map((list) => attribute(list, "abstractNumId")));
  const styledLists = new Set<string>();
  for (const list of numbering ? descendants(numbering, "num") : []) {
    const definition = child(list, "abstractNumId");
    const id = attribute(list, "numId");
    if (id && definition && linked.has(attribute(definition, "val"))) styledLists.add(id);
  }
  const standard = [...byId.values()].find((style) => attribute(style, "type") === "paragraph" && isOn(style, "default", false));
  return { propertiesOf, defaultStyle: standard ? attribute(standard, "styleId") : null, styledLists };
}

/** A drawing that holds one picture. The server keeps it or counts it. */
function isSinglePicture(drawing: Element): boolean {
  return drawing.localName === "drawing" && !drawing.closest("*|AlternateContent")
    && descendants(drawing, "graphicData").some((data) => /\/picture$/u.test(attribute(data, "uri") ?? ""));
}

function lookThrough(node: Element, known: Definitions, found: Set<WordLoss>): void {
  for (const part of Array.from(node.children)) {
    const name = part.localName;
    if (["ins", "del", "moveFrom", "moveTo"].includes(name)) found.add("tracked");
    if (REMOVED.has(name)) continue;
    if (DRAWN.has(name)) {
      if (isSinglePicture(part)) continue;
      const boxes = descendants(part, "txbxContent").filter(hasLetters);
      if (boxes.length > 0) found.add("text_boxes");
      // A drawn rule across the page says nothing.
      const isRule = descendants(part, "rect").some((shape) => attribute(shape, "hr") !== null);
      if (Array.from(part.getElementsByTagName("*")).some(({ localName }) => PICTURE.has(localName)) || (boxes.length === 0 && !isRule)) {
        found.add("pictures");
      }
      continue;
    }
    if (INCLUDED_FILES.has(name)) found.add("pictures");
    else if (name === "footnoteReference" || name === "endnoteReference") found.add("footnotes");
    else if (name === "commentReference") found.add("comments");
    else if (name === "sym" || name === "symEx" || ((name === "checkBox" || name === "ddList") && part.parentElement?.localName === "ffData")) found.add("symbols");
    else if (name === "p") lookAtNumber(part, known, found);
    else if (name === "oMath") found.add("equations");
    else if (name === "tbl" && part.parentElement?.closest("*|tc")) found.add("tables");
    else if (name === "vMerge" || name === "hMerge" || (name === "gridSpan" && Number(attribute(part, "val")) > 1)) found.add("tables");
    else if (name === "r") lookAtRun(part, known, found);
    lookThrough(part, known, found);
  }
}

/** Names a number that the server does not write, because the paragraph's list takes it from a list style. */
function lookAtNumber(paragraph: Element, known: Definitions, found: Set<WordLoss>): void {
  const properties = child(paragraph, "pPr");
  const style = child(properties, "pStyle");
  const sources = [properties, ...known.propertiesOf(style ? attribute(style, "val") : known.defaultStyle).map((one) => child(one, "pPr"))];
  const list = sources.map((source) => child(child(source, "numPr"), "numId")).find(Boolean);
  if (list && known.styledLists.has(attribute(list, "val") ?? "") && hasLetters(paragraph)) found.add("numbers");
}

/** Settings of a run, its own or from its styles, that change what its text says, and that the draft does not keep. */
function lookAtRun(run: Element, known: Definitions, found: Set<WordLoss>): void {
  if (!hasLetters(run)) return;
  const own = child(run, "rPr");
  const named = (holder: Element | undefined, setting: string) => {
    const style = child(holder, setting);
    return style ? attribute(style, "val") : null;
  };
  const chains = [
    known.propertiesOf(named(own, "rStyle")),
    known.propertiesOf(named(child(run.closest("*|p") ?? undefined, "pPr"), "pStyle") ?? known.defaultStyle),
    known.propertiesOf(named(child(run.closest("*|tbl") ?? undefined, "tblPr"), "tblStyle")),
  ].map((chain) => chain.map((style) => child(style, "rPr")));
  // The run's own setting decides. Without one, any of its styles may set it: too much is named rather than too little.
  const has = (setting: string, isSet: (element: Element) => boolean) => {
    const direct = child(own, setting);
    if (direct) return isSet(direct);
    return chains.some((chain) => {
      const nearest = chain.map((properties) => child(properties, setting)).find(Boolean);
      return nearest !== undefined && isSet(nearest);
    });
  };
  if (has("strike", isOn) || has("dstrike", isOn)) found.add("struck_word");
  if (has("vanish", isOn)) found.add("hidden_word");
  if (has("vertAlign", (setting) => attribute(setting, "val") !== "baseline")) found.add("raised");
}

/** Whether a header or footer says anything but the number of its page. */
function saysMore(part: Document): boolean {
  const fields: { instruction: string; isResult: boolean }[] = [];
  const isPageNumber = (instruction: string) => /^\s*(?:PAGE|NUMPAGES|SECTIONPAGES)\b/iu.test(instruction);
  for (const element of Array.from(part.getElementsByTagName("*"))) {
    const field = fields.at(-1);
    if (element.localName === "fldChar") {
      const kind = attribute(element, "fldCharType");
      if (kind === "begin") fields.push({ instruction: "", isResult: false });
      else if (kind === "separate" && field) field.isResult = true;
      else if (kind === "end") fields.pop();
    } else if (element.localName === "instrText" && field && !field.isResult) field.instruction += element.textContent ?? "";
    else if (element.localName === "t" && /[\p{L}\p{N}]/u.test(element.textContent ?? "")) {
      const simple = element.closest("*|fldSimple");
      const isNumber = fields.some(({ instruction }) => isPageNumber(instruction)) || (simple !== null && isPageNumber(attribute(simple, "instr") ?? ""));
      if (!isNumber) return true;
    }
  }
  return [...DRAWN].some((drawn) => descendants(part, drawn).length > 0);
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
  const [, folder, name] = /^(.*\/)?([^/]*)$/u.exec(main)!;
  const relations = `${folder ?? ""}_rels/${name}.rels`;
  const targets = relationships(parts, relations, folder ?? "");
  const listed = xml(parts, relations);
  const partOf = (kind: string) => {
    const relation = (listed ? descendants(listed, "Relationship") : []).find((one) => one.getAttribute("Type")?.endsWith(kind));
    return xml(parts, targets.get(relation?.getAttribute("Id") ?? "") ?? "");
  };
  const found = new Set<WordLoss>();
  lookThrough(body, definitions(partOf("/styles"), partOf("/numbering")), found);
  for (const reference of [...descendants(body, "headerReference"), ...descendants(body, "footerReference")]) {
    const part = xml(parts, targets.get(relationshipId(reference) ?? "") ?? "");
    if (part && saysMore(part)) found.add("headers");
  }
  return [...found];
}
