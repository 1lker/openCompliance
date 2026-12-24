import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { problemText } from "../framework-packs/ImportPackDrawer";
import { ContentStack, DividerRows, ItemLines } from "../ui/layout";
import type { ControlListFormat, ControlListProblem } from "./transport";
import type { MissingStatus } from "../ui/forms/useMissingInput";
import { Notice } from "../ui/states";

/** Matches `ControlListFile` / `ControlRow` in `control_register/starter_controls/import.rs`. */
const csvImportExample = () => [
  "title,objective,scope,review_interval,requirements",
  translate("databaseBackupsBackUpProductionDataProductionQuarterly"),
].join("\n");

const jsonImportExample = () => [
  "{",
  '  "formatVersion": 1,',
  '  "controls": [{',
  translate("titleDatabaseBackups"),
  translate("objectiveBackUpProductionDataDaily"),
  translate("scopeProduction"),
  '    "reviewInterval": "quarterly",',
  '    "requirements": ["CC7.5"]',
  "  }]",
  "}",
].join("\n");

function listProblemText(code: ControlListProblem["code"]) {
  if (code === "malformed_file") return translate("theFileIsNotValidJSONInTheText");
  if (code === "malformed_row") return translate("rowDoesNotHaveTheTitleObjectiveScope");
  return problemText[code];
}

function problemPlace(format: ControlListFormat, problem: ControlListProblem) {
  if (!problem.line) return "";
  return format === "json" && problem.code !== "malformed_file" ? translate("control1", { value: problem.line }) : translate("line1", { value: problem.line });
}

/**
 * The standalone Import controls drawer body: server validation problems at top, CSV/JSON upload
 * with format example, and owner picker supplied by the drawer.
 */
export function ControlListImport({ format, file, fileStatus, problems, isBusy, ownerPicker, onFormatChange, onFileChange }: {
  format: ControlListFormat;
  file: File | null;
  fileStatus?: MissingStatus;
  problems: readonly ControlListProblem[];
  isBusy: boolean;
  ownerPicker: ReactNode;
  onFormatChange: (format: ControlListFormat) => void;
  onFileChange: (file: File | null) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <ContentStack>
      {problems.length > 0 && (
        <Notice status="error"
          title={t("importProblems", { count: problems.length, value: formatCount(problems.length) })}>
          <DividerRows kind="log" aria-label={t("problems")}>
            {problems.map((problem, index) => {
              const place = [problemPlace(format, problem), problem.identifier ?? ""].filter(Boolean).join(" · ");
              return (
                <ItemLines
                  key={index}
                  lead={<Text>{listProblemText(problem.code)}</Text>}
                  supporting={place || undefined}
                />
              );
            })}
          </DividerRows>
        </Notice>
      )}
      <RadioList label={t("fileFormat")} value={format} orientation="horizontal" isDisabled={isBusy}
        onChange={(value) => {
          const next: ControlListFormat = value === "json" ? "json" : "csv";
          if (next !== format) onFormatChange(next);
        }}>
        <RadioListItem value="csv" label={t("csv")} />
        <RadioListItem value="json" label={t("json")} />
      </RadioList>
      <FileInput key={format} label={t("file")} value={file} status={fileStatus} isDisabled={isBusy}
        accept={format === "csv" ? ".csv,text/csv" : ".json,application/json"}
        labelTooltip={format === "csv"
          ? t("optionalHeaderRowSeparateMultipleRequirementCodesWith")
          : undefined}
        onChange={(value) => onFileChange(Array.isArray(value) ? value[0] ?? null : value)} />
      <CodeBlock
        title={t("example")}
        language={format === "json" ? "json" : "text"}
        isWrapped
        code={format === "json" ? jsonImportExample() : csvImportExample()}
      />
      {ownerPicker}
    </ContentStack>
  );
}
