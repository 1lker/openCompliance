import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FileInput } from "@astryxdesign/core/FileInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { bounded } from "../program-scope/useScopeRecords";
import {
  importPack, newRequestId, previewImport, type ImportPreview, type ImportSource, type PackProblem, type PackSummary,
} from "./transport";

export const problemText: Record<PackProblem["code"], string> = {
  malformed_file: "The file is not valid JSON in the pack format",
  unsupported_format_version: "Unsupported format version",
  invalid_framework: "Framework identifier must use lowercase letters, digits and . _ -",
  invalid_edition: "Edition must use lowercase letters, digits and . _ -",
  invalid_name: "Framework name is missing or too long",
  invalid_note: "Source and licence notes are required",
  unknown_legacy_framework: "Unknown citation framework",
  no_requirements: "The pack has no requirements",
  invalid_identifier: "Identifier must use letters, digits and . _ -",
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
  const requestId = useRef(newRequestId());
  const lifetime = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [isOpen]);

  function changed() {
    setPreview(undefined);
    requestId.current = newRequestId();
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
      if (action === "check") setPreview(await previewImport(access, input, requestId.current, bounded(signal)));
      else onImported(await importPack(access, input, requestId.current, bounded(signal)));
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
    <Drawer isOpen={isOpen} onOpenChange={(open) => { if (!open) onClose(); }} label="Import custom pack" purpose="form"
      width="36rem" experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title="Import custom pack" subtitle="Custom packs are labelled custom and are never shown as an official edition."
          onOpenChange={(open) => { if (!open) onClose(); }} />}
        content={(
          <LayoutContent>
            <FormLayout defaultOptionality="required">
              {error && <Banner status="error" role="alert" title={error} />}
              <RadioList label="File format" value={format} orientation="horizontal"
                onChange={(value) => { setFormat(value === "json" ? "json" : "csv"); changed(); }}>
                <RadioListItem value="csv" label="CSV" />
                <RadioListItem value="json" label="Pack file (JSON)" />
              </RadioList>
              <FileInput label="File" value={file} accept={format === "csv" ? ".csv,text/csv" : ".json,application/json"}
                description={format === "csv" ? "Columns: identifier, title, parent. A header row is optional." : "The documented framework pack format."}
                onChange={(value) => { setFile(Array.isArray(value) ? value[0] ?? null : value); changed(); }} />
              {format === "csv" && (
                <>
                  <TextInput label="Framework identifier" description="Lowercase letters, digits and . _ -" value={framework}
                    onChange={(value) => { setFramework(value); changed(); }} />
                  <TextInput label="Framework name" value={name} onChange={(value) => { setName(value); changed(); }} />
                  <TextInput label="Edition" description="Lowercase letters, digits and . _ -" value={edition}
                    onChange={(value) => { setEdition(value); changed(); }} />
                  <TextArea label="Source note" value={sourceNote} onChange={(value) => { setSourceNote(value); changed(); }} />
                  <TextArea label="Licence note" value={licenceNote} onChange={(value) => { setLicenceNote(value); changed(); }} />
                </>
              )}
              {preview && preview.problems.length > 0 && (
                <Banner status="error" role="alert" title={`${preview.problems.length} problems found. Nothing was imported.`} collapsible={false}>
                  <List aria-label="Problems" hasDividers>
                    {preview.problems.map((problem, index) => (
                      <ListItem key={index} label={problemText[problem.code]}
                        description={[problem.line ? `Line ${problem.line}` : "", problem.identifier ?? ""].filter(Boolean).join(" · ")} />
                    ))}
                  </List>
                </Banner>
              )}
              {valid && (
                <Text as="p" role="status">
                  {preview.unchanged ? "This workspace already holds this exact pack. Importing changes nothing."
                    : `${preview.requirements.length} requirements ready to import as ${preview.name} (${preview.edition}).`}
                </Text>
              )}
            </FormLayout>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center">
              {valid ? <Button label="Import and activate" variant="primary" isLoading={busy} isDisabled={busy} onClick={() => void run("import")} />
                : <Button label="Check file" variant="primary" isLoading={busy} isDisabled={busy || missing !== ""} onClick={() => void run("check")} />}
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
              {missing && <Text type="supporting">{missing}</Text>}
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
