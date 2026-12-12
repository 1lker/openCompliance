import { Banner } from "@astryxdesign/core/Banner";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DividerRows, InlineFacts, ItemLines } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  importPack, previewImport, type ImportPreview, type ImportSource, type PackProblem, type PackSummary,
} from "./transport";

/** Matches `PackFile` / `RequirementEntry` in `framework_packs/format.rs`. */
const JSON_PACK_EXAMPLE = [
  "{",
  '  "formatVersion": 2,',
  '  "framework": "northwind-vendor-security",',
  '  "name": "Northwind vendor security standard",',
  '  "edition": "2026",',
  '  "sourceNote": "Northwind security team",',
  '  "licenceNote": "Internal use",',
  '  "requirements": [',
  '    { "identifier": "S1", "title": "Access control", "section": true },',
  '    { "identifier": "S1.1", "title": "Quarterly access review", "parent": "S1" }',
  "  ]",
  "}",
].join("\n");

export const problemText: Record<PackProblem["code"], string> = {
  malformed_file: "The file is not valid JSON in the pack format",
  unsupported_format_version: "Unsupported format version",
  unknown_field: "The pack format has no field by this name",
  field_not_in_format_version: "This field needs a later format version",
  missing_field: "A required field is missing",
  duplicate_field: "The field is given twice",
  invalid_field: "This field's value is not in the expected form",
  unknown_policy_need: "Unknown policy need",
  duplicate_policy: "A policy or its starter control is listed twice",
  unknown_starter_control: "Unknown starter control",
  unknown_policy_requirement: "The policy names a requirement the pack does not have",
  policy_names_section: "The policy names a section, not a requirement",
  invalid_framework: "Framework identifier must use lowercase letters, digits and . _ -",
  invalid_edition: "Edition must use lowercase letters, digits and . _ -",
  invalid_name: "Framework name is missing or too long",
  invalid_note: "Source and licence notes are required",
  unknown_legacy_framework: "Unknown citation framework",
  no_requirements: "The pack has no requirements",
  invalid_identifier: "Identifier must use letters, digits, spaces and . _ - ( ) &",
  duplicate_identifier: "Duplicate identifier",
  empty_title: "Title is empty",
  invalid_title: "Title is too long",
  invalid_description: "Description is too long",
  missing_parent: "Parent identifier does not exist",
  parent_cycle: "Parent chain loops back to this requirement",
  malformed_row: "Row is not identifier, title, parent",
  no_controls: "The list has no controls",
  invalid_objective: "Objective is empty or too long",
  invalid_scope: "Scope is empty or too long",
  invalid_review_interval: "Review interval must be monthly, quarterly, half-yearly or yearly",
  unknown_requirement: "No active framework has this requirement",
  ambiguous_requirement: "More than one active framework has this requirement",
};

const policyProblemCodes: ReadonlySet<PackProblem["code"]> = new Set<PackProblem["code"]>([
  "unknown_policy_need",
  "duplicate_policy",
  "unknown_starter_control",
  "unknown_policy_requirement",
  "policy_names_section",
]);

function isPolicyProblem(problem: PackProblem) {
  return policyProblemCodes.has(problem.code)
    || Boolean(problem.field?.startsWith("requiredPolicies."))
    || (problem.field === "requiredPolicies" && problem.code === "invalid_field");
}

// A JSON pack's problems count requirements or required policies; only an unreadable file points at a line.
function problemPlaceParts(problem: PackProblem, format: "csv" | "json") {
  const position = !problem.line ? ""
    : format !== "json" || problem.code === "malformed_file" ? `Line ${problem.line}`
    : isPolicyProblem(problem) ? `Policy ${problem.line}` : `Requirement ${problem.line}`;
  return [position, problem.identifier ?? "", problem.field ? `Field ${problem.field}` : ""].filter(Boolean);
}

export default function ImportPackDrawer({ access, isOpen, onClose, onImported, onScopeFailure }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onImported: (pack: PackSummary) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const [format, setFormat] = useState<"csv" | "json">("csv");
  const [file, setFile] = useState<File | null>(null);
  const [framework, setFramework] = useState("");
  const [name, setName] = useState("");
  const [edition, setEdition] = useState("");
  const [sourceNote, setSourceNote] = useState("");
  const [licenceNote, setLicenceNote] = useState("");
  const [preview, setPreview] = useState<ImportPreview>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [openSession, setOpenSession] = useState(0);
  const requestId = useRef(createRequestId());
  const lifetime = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setFormat("csv");
    setFile(null);
    setFramework("");
    setName("");
    setEdition("");
    setSourceNote("");
    setLicenceNote("");
    setPreview(undefined);
    setError("");
    setOpenSession((current) => current + 1);
    requestId.current = createRequestId();
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [isOpen]);

  function changed() {
    setPreview(undefined);
    requestId.current = createRequestId();
  }

  async function source(): Promise<ImportSource | undefined> {
    if (!file) return undefined;
    const content = await file.text();
    return format === "json" ? { format, content } : { format, content, framework, name, edition, sourceNote, licenceNote };
  }

  async function run(action: "check" | "import") {
    const signal = lifetime.current?.signal;
    const input = await source();
    if (!signal || !input || busy) return;
    setBusy(true);
    setError("");
    try {
      if (action === "check") setPreview(await previewImport(access, input, requestId.current, withRequestTimeout(signal)));
      else onImported(await importPack(access, input, requestId.current, withRequestTimeout(signal)));
    } catch (failure) {
      if (!onScopeFailure(failure)) {
        setError(action === "check" ? "Could not check the file. Try again." : "Could not import the pack. Check the file again.");
      }
    } finally {
      setBusy(false);
    }
  }

  const missing = !file ? "Choose a file to check." : format === "csv" && (!framework || !name || !edition || !sourceNote || !licenceNote)
    ? "Fill in the framework details." : "";
  const valid = preview && preview.problems.length === 0;

  return (
    <FormDrawer isOpen={isOpen} title="Import custom pack" size="wide"
      subtitle="Custom packs are labelled custom and are never shown as an official edition." onClose={onClose}
      onSubmit={() => void run(valid ? "import" : "check")} submitLabel={valid ? "Import and activate" : "Check file"}
      isSubmitting={busy} disabledReason={valid ? undefined : missing || undefined} error={error || undefined}
      isDirty={file !== null || framework !== "" || name !== "" || edition !== "" || sourceNote !== "" || licenceNote !== ""}>
      <RadioList label="File format" value={format} orientation="horizontal" isDisabled={busy}
        onChange={(value) => { setFormat(value === "json" ? "json" : "csv"); changed(); }}>
        <RadioListItem value="csv" label="CSV" />
        <RadioListItem value="json" label="Pack file (JSON)" />
      </RadioList>
      <FileInput key={openSession} label="File" value={file} isDisabled={busy}
        accept={format === "csv" ? ".csv,text/csv" : ".json,application/json"}
        description={format === "csv"
          ? "Columns: identifier, title, parent. A header row is optional."
          : "Fields: formatVersion (1 or 2), framework, name, edition, sourceNote, licenceNote and requirements."}
        onChange={(value) => { setFile(Array.isArray(value) ? value[0] ?? null : value); changed(); }} />
      {format === "json" && (
        <CodeBlock
          title="Example"
          language="json"
          isWrapped
          code={JSON_PACK_EXAMPLE}
        />
      )}
      {format === "csv" && (
        <>
          <TextInput label="Framework identifier" description="Lowercase letters, digits and . _ -"
            placeholder="northwind-vendor-security" value={framework}
            isDisabled={busy} onChange={(value) => { setFramework(value); changed(); }} />
          <TextInput label="Framework name" placeholder="Northwind vendor security standard" value={name} isDisabled={busy}
            onChange={(value) => { setName(value); changed(); }} />
          <TextInput label="Edition" description="Lowercase letters, digits and . _ -"
            placeholder="2026" value={edition}
            isDisabled={busy} onChange={(value) => { setEdition(value); changed(); }} />
          <TextInput label="Source note" placeholder="Written by Northwind security" value={sourceNote} isDisabled={busy}
            onChange={(value) => { setSourceNote(value); changed(); }} />
          <TextInput label="Licence note" placeholder="Internal use" value={licenceNote} isDisabled={busy}
            onChange={(value) => { setLicenceNote(value); changed(); }} />
        </>
      )}
      {preview && preview.problems.length > 0 && (
        <Banner status="error" role="alert"
          title={`${preview.problems.length} ${preview.problems.length === 1 ? "problem" : "problems"} found in this file.`}
          collapsible={false}>
          <DividerRows kind="log" aria-label="Problems">
            {preview.problems.map((problem, index) => {
              const place = problemPlaceParts(problem, format);
              return (
                <ItemLines
                  key={index}
                  lead={<Text>{problemText[problem.code]}</Text>}
                  supporting={place.length > 0 ? <InlineFacts items={place} /> : undefined}
                />
              );
            })}
          </DividerRows>
        </Banner>
      )}
      {valid && (
        <Text as="p" role="status">
          {preview.unchanged ? "This workspace already holds this exact pack. Importing changes nothing."
            : `${preview.requirements.length} requirements ready to import as ${preview.name} (${preview.edition}).`}
        </Text>
      )}
    </FormDrawer>
  );
}
