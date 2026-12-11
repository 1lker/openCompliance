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
const JSON_IMPORT_EXAMPLE = JSON.stringify(
  {
    formatVersion: 1,
    controls: [
      {
        title: "Backups and restore tests",
        objective: "Production data is backed up and restores are tested.",
        scope: "Production databases",
        reviewInterval: "quarterly",
        requirements: ["CC7.5"],
      },
    ],
  },
  null,
  2,
);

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
 * The "Import a list" mode of the starter controls drawer: CSV or JSON upload, owner picker supplied by the drawer,
 * and row-level validation problems returned by the server.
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
          ? "Columns: title, objective, scope, review interval (monthly, quarterly, half-yearly or yearly), requirement codes separated by semicolons. A header row is optional."
          : "Fields: formatVersion (1) and controls, each with title, objective, scope, reviewInterval (monthly, quarterly, half_yearly or yearly) and optional requirements codes."}
        onChange={(value) => onFileChange(Array.isArray(value) ? value[0] ?? null : value)} />
      {format === "json" && (
        <CodeBlock
          title="Example JSON"
          language="json"
          isWrapped
          code={JSON_IMPORT_EXAMPLE}
        />
      )}
      {ownerPicker}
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
    </ContentStack>
  );
}
