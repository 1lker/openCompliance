import type { PageHelp } from "./ui/layout/PageHelp";
import { viewDescription, type View } from "./workspace-nav";

const DOCS = "https://github.com/1lker/openCompliance/blob/main/docs";

/**
 * The (i) help of each view that has one (preview: Controls, Risks, Trust Center and every connection page). The
 * overview starts with the view's description, which the page then no longer draws under its title.
 */
const helpByView: Partial<Record<View, PageHelp>> = {
  controls: {
    overview: "The controls you operate, with their owners, evidence and review dates. Each control says what you do, "
      + "who owns it and which framework requirements it answers.",
    howTo: [
      { title: "Add a control", body: "Choose New control, or start from the starter controls of an active framework on Frameworks." },
      { title: "Keep evidence current", body: "Link a connector test or a document as evidence. A control whose evidence is missing or failed shows it beside its title." },
      { title: "Review on time", body: "Every control has a review date. Yours filters the list to the controls you own, Due first puts the next reviews at the top." },
    ],
    docs: [
      { label: "Frameworks and starter controls", href: `${DOCS}/framework-packs.md` },
      { label: "Glossary", href: `${DOCS}/glossary.md` },
    ],
  },
  "risk-register": {
    overview: "Risks to the program, with their owners, ratings and treatment. A rating is likelihood × impact, "
      + "before and after the controls that treat it.",
    howTo: [
      { title: "Add a risk", body: "Choose Add risk, describe what could happen and rate it. Link the controls that reduce it." },
      { title: "Reassess", body: "Open a risk and choose Reassess risk when its likelihood, impact or treatment changes. Each assessment is kept as a revision." },
      { title: "Accept or close", body: "An accepted risk records who accepted the residual rating and until when. A closed risk moves to Closed." },
    ],
    docs: [{ label: "Glossary", href: `${DOCS}/glossary.md` }],
  },
  "trust-center": {
    overview: "Published security documents and the public subprocessor list for external readers.",
    howTo: [
      { title: "Publish a document", body: "Choose Publish document and pick an evidence document. Anyone downloads it, or visitors ask for it." },
      { title: "Access requests", body: "Visitors ask for documents shared on request. An approval sends them a private link that ends on its own." },
      { title: "Frameworks and subprocessors", body: "Frameworks lists your active frameworks from Frameworks; the subprocessor list shows the in-use subprocessors from Vendors. Each is hidden until you turn it on." },
    ],
    docs: [{ label: "Vendor register", href: `${DOCS}/vendor-register.md` }],
  },
};

const CONNECTION = /^What Open Compliance reads from (.+), when it runs and how its tests? ran\.$/;

/** A connection page's help: its one-line description, then the same three steps every connector follows. */
function connectionHelp(description: string, name: string): PageHelp {
  return {
    overview: description,
    howTo: [
      { title: "Connect", body: `An administrator connects ${name} with read-only access. Open Compliance never changes anything in ${name}.` },
      { title: "When it runs", body: "Each connected source runs on its schedule, and Run again starts a run now. Every run keeps its receipt." },
      { title: "Read the results", body: "Each test shows its result, the source coverage and what was read. A source that could not be read is insufficient evidence, never a pass." },
    ],
    docs: [{ label: "Connector setup guide", href: `${DOCS}/connector-setup.md` }],
  };
}

export function pageHelp(view: View | undefined): PageHelp | undefined {
  if (!view) return undefined;
  const own = helpByView[view];
  if (own) return own;
  const description = viewDescription(view);
  const connection = description?.match(CONNECTION);
  return connection && description ? connectionHelp(description, connection[1]!) : undefined;
}
