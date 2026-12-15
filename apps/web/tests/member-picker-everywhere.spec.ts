import { expect, test } from "@playwright/test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

// Every owner, assignee and reviewer field chooses its person through the one member picker,
// `PersonPicker` in src/ui/pickers. This reads the source, so it needs no browser page.

const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const PICKER = "src/ui/pickers/PersonPicker.tsx";
/** A field label that names a person's relationship to the record. */
const PERSON_LABEL = /\b(owner|assignee|reviewer|tester|participant|approver)\b/i;
/** Components that take input. A person field built from one of these instead of the picker is a second picker. */
const INPUTS = ["Selector", "ComplexSelector", "MultiSelector", "Typeahead", "Tokenizer", "TextInput", "RadioList"];
/** Filters that narrow a register by owner choose no person for a record, rather than assigning one. */
const OWNER_FILTERS = [
  'src/evidence-register/EvidenceRegister.tsx: <MultiSelector label="Owner">',
  'src/controls/ControlRegister.tsx: <Selector label="Owner">',
  'src/risk-register/RiskRegister.tsx: <Selector label="Owner">',
  'src/vendors/VendorList.tsx: <MultiSelector label="Owner">',
  'src/policies/PolicyRegister.tsx: <MultiSelector label="Owner">',
  'src/test-catalog/TestCatalog.tsx: <Selector label="Owner">',
];

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === "gallery" || name === "generated" ? [] : sources(path);
    return path.endsWith(".tsx") ? [path] : [];
  });
}

/** Each JSX element of `component` with its literal `label`, as written in the file. */
function labelledElements(text: string, component: string): string[] {
  const opening = new RegExp(`<${component}\\b([^>]*?(?:=>[^>]*?)*)/?>`, "gs");
  return [...text.matchAll(opening)].flatMap((match) => {
    const label = /\blabel=(?:"([^"]*)"|\{`([^`]*)`\})/.exec(match[1] ?? "");
    return label ? [label[1] ?? label[2] ?? ""] : [];
  });
}

test("no owner, assignee or reviewer field takes its person through anything but the member picker", () => {
  const offenders: string[] = [];
  for (const file of sources(SRC)) {
    const name = relative(join(SRC, ".."), file).replaceAll("\\", "/");
    if (name === PICKER) continue;
    const text = readFileSync(file, "utf8");
    for (const component of INPUTS) {
      for (const label of labelledElements(text, component)) {
        const element = `${name}: <${component} label="${label}">`;
        if (PERSON_LABEL.test(label) && !OWNER_FILTERS.includes(element)) offenders.push(element);
      }
    }
  }
  expect(offenders).toEqual([]);
});

test("every form that assigns a person uses the member picker", () => {
  const forms = [
    "src/check-exceptions/ExceptionForm.tsx",
    "src/remediation/RemediationOwnerPanel.tsx",
    "src/remediation/OverviewAssignPanel.tsx",
    "src/connector-remediation/AssignTaskDrawer.tsx",
    "src/controls/EvidenceRequestForm.tsx",
    "src/controls/EvidenceRequestReviewForm.tsx",
    "src/controls/ReassignEvidenceRequestDialog.tsx",
    "src/controls/ControlDefinitionForm.tsx",
    "src/risk-register/RiskForm.tsx",
    "src/external-findings/CreateFindingForm.tsx",
    "src/vendors/VendorDrawers.tsx",
    "src/evidence-documents/DocumentUploadDrawer.tsx",
    "src/starter-controls/StarterControlsDrawer.tsx",
    "src/audit-engagements/CreateEngagementForm.tsx",
    "src/audit-engagements/InviteReviewerDrawer.tsx",
  ];
  const missing = forms.filter((form) => {
    const text = readFileSync(join(SRC, "..", form), "utf8");
    return !/import \{ PersonPicker\b[^}]*\} from "[./]*ui\/pickers\/PersonPicker"/.test(text) || !text.includes("<PersonPicker");
  });
  expect(missing).toEqual([]);
});
