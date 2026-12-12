import { Banner } from "@astryxdesign/core/Banner";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { problemText } from "../framework-packs/ImportPackDrawer";
import { ContentStack, DividerRows, ItemLines } from "../ui/layout";
import type { ControlListFormat, ControlListProblem } from "./transport";

/** Matches `ControlListFile` / `ControlRow` in `control_register/starter_controls/import.rs`. */
const CSV_IMPORT_EXAMPLE = [
  "title,objective,scope,review_interval,requirements",
  "Database backups,Back up production data daily.,Production,quarterly,CC7.5",
].join("\n");

const JSON_IMPORT_EXAMPLE = [
  "{",
  '  "formatVersion": 1,',
  '  "controls": [{',
  '    "title": "Database backups",',
  '    "objective": "Back up production data daily.",',
  '    "scope": "Production",',
  '    "reviewInterval": "quarterly",',
  '    "requirements": ["CC7.5"]',
  "  }]",
  "}",
].join("\n");

const listProblemText: Record<ControlListProblem["code"], string> = {
  ...problemText,
  malformed_file: "The file is not valid JSON in the control list format",
  malformed_row: "Row does not have the title, objective, scope, review interval and requirements columns",
};

function problemPlace(format: ControlListFormat, problem: ControlListProblem) {
  if (!problem.line) return "";
  return format === "json" && problem.code !== "malformed_file" ? `Control ${problem.line}` : `Line ${problem.line}`;
}

/**
 * The standalone Import controls drawer body: server validation problems at top, CSV/JSON upload
 * with format example, and owner picker supplied by the drawer.
 */
export function ControlListImport({ format, file, problems, isBusy, ownerPicker, onFormatChange, onFileChange }: {
  format: ControlListFormat;
  file: File | null;
  problems: readonly ControlListProblem[];
  isBusy: boolean;
  ownerPicker: ReactNode;
  onFormatChange: (format: ControlListFormat) => void;
  onFileChange: (file: File | null) => void;
}) {
  return (
    <ContentStack>
      {problems.length > 0 && (
        <Banner status="error" role="alert"
          title={`${problems.length} ${problems.length === 1 ? "problem" : "problems"} found. Nothing was imported.`}
          collapsible={false}>
          <DividerRows kind="log" aria-label="Problems">
            {problems.map((problem, index) => {
              const place = [problemPlace(format, problem), problem.identifier ?? ""].filter(Boolean).join(" · ");
              return (
                <ItemLines
                  key={index}
                  lead={<Text>{listProblemText[problem.code]}</Text>}
                  supporting={place || undefined}
                />
              );
            })}
          </DividerRows>
        </Banner>
      )}
      <RadioList label="File format" value={format} orientation="horizontal" isDisabled={isBusy}
        onChange={(value) => {
          const next: ControlListFormat = value === "json" ? "json" : "csv";
          if (next !== format) onFormatChange(next);
        }}>
        <RadioListItem value="csv" label="CSV" />
        <RadioListItem value="json" label="JSON" />
      </RadioList>
      <FileInput key={format} label="File" value={file} isDisabled={isBusy}
        accept={format === "csv" ? ".csv,text/csv" : ".json,application/json"}
        description={format === "csv"
          ? "Optional header row. Separate multiple requirement codes with semicolons."
          : "Upload a JSON file matching the example below."}
        onChange={(value) => onFileChange(Array.isArray(value) ? value[0] ?? null : value)} />
      <CodeBlock
        title="Example"
        language={format === "json" ? "json" : "text"}
        isWrapped
        code={format === "json" ? JSON_IMPORT_EXAMPLE : CSV_IMPORT_EXAMPLE}
      />
      {ownerPicker}
    </ContentStack>
  );
}
