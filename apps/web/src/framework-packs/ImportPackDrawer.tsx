import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount } from "../ui/format";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DividerRows, InlineFacts, ItemLines } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  importPack, previewImport, type ImportPreview, type ImportSource, type PackProblem, type PackSummary,
} from "./transport";
import { Notice } from "../ui/states";
import { useMissingInput } from "../ui/forms/useMissingInput";

/** Matches `PackFile` / `RequirementEntry` in `framework_packs/format.rs`. */
const jsonPackExample = () => [
  "{",
  '  "formatVersion": 2,',
  '  "framework": "northwind-vendor-security",',
  translate("nameNorthwindVendorSecurityStandard"),
  '  "edition": "2026",',
  translate("sourcenoteNorthwindSecurityTeam"),
  translate("licencenoteInternalUse"),
  '  "requirements": [',
  translate("identifierS1TitleAccessControlSectionTrue"),
  translate("identifierS11TitleQuarterlyAccessReviewParent"),
  "  ]",
  "}",
].join("\n");

export const problemText: Record<PackProblem["code"], string> = {
  get malformed_file() { return translate("theFileIsNotValidJSONInThe"); },
  get unsupported_format_version() { return translate("unsupportedFormatVersion"); },
  get unknown_field() { return translate("thePackFormatHasNoFieldByThis"); },
  get field_not_in_format_version() { return translate("thisFieldNeedsALaterFormatVersion"); },
  get missing_field() { return translate("aRequiredFieldIsMissing"); },
  get duplicate_field() { return translate("theFieldIsGivenTwice"); },
  get invalid_field() { return translate("thisFieldSValueIsNotInThe"); },
  get unknown_policy_need() { return translate("unknownPolicyNeed"); },
  get duplicate_policy() { return translate("aPolicyOrItsStarterControlIsListed"); },
  get unknown_starter_control() { return translate("unknownStarterControl"); },
  get unknown_policy_requirement() { return translate("thePolicyNamesARequirementThePackDoes"); },
  get policy_names_section() { return translate("thePolicyNamesASectionNotARequirement"); },
  get invalid_framework() { return translate("frameworkIdentifierMustUseLowercaseLettersDigitsAnd"); },
  get invalid_edition() { return translate("editionMustUseLowercaseLettersDigitsAnd"); },
  get invalid_name() { return translate("frameworkNameIsMissingOrTooLong"); },
  get invalid_note() { return translate("sourceAndLicenceNotesAreRequired"); },
  get unknown_legacy_framework() { return translate("unknownCitationFramework"); },
  get no_requirements() { return translate("thePackHasNoRequirements"); },
  get invalid_identifier() { return translate("identifierMustUseLettersDigitsSpacesAnd"); },
  get duplicate_identifier() { return translate("duplicateIdentifier"); },
  get empty_title() { return translate("titleIsEmpty"); },
  get invalid_title() { return translate("titleIsTooLong"); },
  get invalid_description() { return translate("descriptionIsTooLong"); },
  get missing_parent() { return translate("parentIdentifierDoesNotExist"); },
  get parent_cycle() { return translate("parentChainLoopsBackToThisRequirement"); },
  get malformed_row() { return translate("rowIsNotIdentifierTitleParent"); },
  get no_controls() { return translate("theListHasNoControls"); },
  get invalid_objective() { return translate("objectiveIsEmptyOrTooLong"); },
  get invalid_scope() { return translate("scopeIsEmptyOrTooLong"); },
  get invalid_review_interval() { return translate("reviewIntervalMustBeMonthlyQuarterlyHalfYearly"); },
  get unknown_requirement() { return translate("noActiveFrameworkHasThisRequirement"); },
  get ambiguous_requirement() { return translate("moreThanOneActiveFrameworkHasThisRequirement"); },
  get unreadable_publisher_file() { return translate("thisIsNotThePublisherSFileIn"); },
};

type Publisher = Extract<ImportSource, { format: "publisher" }>["publisher"];
type FileFormat = "csv" | "json" | Publisher;

/** Publisher files, read as the publisher ships them. Their licences let a workspace use them but not let us ship them. */
const publisherFiles: Record<Publisher, { accept: string; description: string }> = {
  bsi_c5: {
    accept: ".zip,application/zip",
    get description() { return translate("theBSISMachineReadableC5ArchiveC5"); },
  },
  cis_controls: {
    accept: ".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    get description() { return translate("theCISControlsWorkbookUnchanged"); },
  },
  iso_iec_42001: {
    accept: ".epub,application/epub+zip",
    get description() { return translate("chooseYourLicensedEnglishISOIEC420012023"); },
  },
  vda_isa: {
    accept: ".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    get description() { return translate("theVDAISAWorkbookSuchAsIsa2027En"); },
  },
};

function isPublisherFormat(format: string): format is Publisher {
  return Object.hasOwn(publisherFiles, format);
}

/** Base64 of a file's bytes, in chunks small enough for String.fromCharCode. */
async function base64Of(file: File) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let start = 0; start < bytes.length; start += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(start, start + 0x8000));
  }
  return btoa(binary);
}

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
function problemPlaceParts(problem: PackProblem, format: FileFormat) {
  if (isPublisherFormat(format)) return problem.field ? [translate("part1", { value: problem.field })] : [];
  const position = !problem.line ? ""
    : format !== "json" || problem.code === "malformed_file" ? translate("line1", { value: problem.line })
    : isPolicyProblem(problem) ? translate("policy1", { value: problem.line }) : translate("requirement1", { value: problem.line });
  return [position, problem.identifier ?? "", problem.field ? translate("field1", { value: problem.field }) : ""].filter(Boolean);
}

export default function ImportPackDrawer({ access, isOpen, onClose, onImported, onScopeFailure }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onImported: (pack: PackSummary) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const [format, setFormat] = useState<FileFormat>("csv");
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
    if (isPublisherFormat(format)) return { format: "publisher", publisher: format, content: await base64Of(file) };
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
        setError(action === "check" ? t("couldNotCheckTheFileTryAgain") : t("couldNotImportThePackCheckTheFile"));
      }
    } finally {
      setBusy(false);
    }
  }

  const valid = preview && preview.problems.length === 0;

  const { showMissing, missingStatus } = useMissingInput(valid ? null
    : !file ? ["file", t("chooseAFileToCheck")]
      : format === "iso_iec_42001" && file.size >= 1.5 * 1024 * 1024 ? ["file", t("chooseAnEPUBSmallerThan15MiB")]
        : format === "csv" && !(name && framework && edition && sourceNote && licenceNote)
          ? [!name ? "name" : !framework ? "framework" : !edition ? "edition" : !sourceNote ? "sourceNote" : "licenceNote", t("fillInTheFrameworkDetails")]
          : null, isOpen);
  return (
    <FormDrawer isOpen={isOpen} title={t("importCustomPack")} size="wide"
      onClose={onClose}
      onSubmit={() => void run(valid ? "import" : "check")} submitLabel={valid ? t("importAndActivate") : t("checkFile")}
      isSubmitting={busy} onMissing={showMissing} error={error || undefined}
      isDirty={file !== null || framework !== "" || name !== "" || edition !== "" || sourceNote !== "" || licenceNote !== ""}>
      <FormSection title={t("packFile")} description={t("customPacksAreLabelledCustomAndAreNever")}>
        <Selector label={t("fileFormat")} value={format} isDisabled={busy}
          options={[
            { value: "csv", label: t("csv") },
            { value: "json", label: t("packFileJSON") },
            { value: "bsi_c5", label: t("bsiC5Archive") },
            { value: "vda_isa", label: t("vdaISAWorkbook") },
            { value: "cis_controls", label: t("cisControlsWorkbook") },
            { value: "iso_iec_42001", label: t("isoIEC42001EPUB") },
          ]}
          onChange={(value) => {
            setFormat(value === "json" || (value != null && isPublisherFormat(value)) ? value : "csv");
            setFile(null);
            changed();
          }} />
        <FileInput key={openSession} label={t("file")} status={missingStatus("file")} value={file} isDisabled={busy}
          accept={isPublisherFormat(format) ? publisherFiles[format].accept : format === "csv" ? ".csv,text/csv" : ".json,application/json"}
          labelTooltip={isPublisherFormat(format) ? publisherFiles[format].description
            : format === "csv" ? t("columnsIdentifierTitleParentAHeaderRowIs")
            : t("fieldsFormatVersion1Or2FrameworkNameEdition")}
          onChange={(value) => { setFile(Array.isArray(value) ? value[0] ?? null : value); changed(); }} />
        {format === "json" && (
          <CodeBlock
            title={t("example")}
            language="json"
            isWrapped
            code={jsonPackExample()}
          />
        )}
      </FormSection>
      {format === "csv" && (
        <FormSection title={t("details")}>
          <TextInput label={t("frameworkName")} status={missingStatus("name")} value={name} isDisabled={busy}
            onChange={(value) => { setName(value); changed(); }} />
          <FieldPair>
            <TextInput label={t("frameworkIdentifier")} status={missingStatus("framework")} labelTooltip={t("lowercaseLettersDigitsAnd")}
              value={framework}
              isDisabled={busy} onChange={(value) => { setFramework(value); changed(); }} />
            <TextInput label={t("edition")} status={missingStatus("edition")} labelTooltip={t("lowercaseLettersDigitsAnd")}
              value={edition}
              isDisabled={busy} onChange={(value) => { setEdition(value); changed(); }} />
          </FieldPair>
          <TextInput label={t("sourceNote")} status={missingStatus("sourceNote")} value={sourceNote} isDisabled={busy}
            onChange={(value) => { setSourceNote(value); changed(); }} />
          <TextInput label={t("licenceNote")} status={missingStatus("licenceNote")} value={licenceNote} isDisabled={busy}
            onChange={(value) => { setLicenceNote(value); changed(); }} />
        </FormSection>
      )}
      {((preview && preview.problems.length > 0) || valid) && (
        <FormSection title={t("checkResult")}>
          {preview && preview.problems.length > 0 && (
            <Notice status="error"
              title={t("fileProblems", { count: preview.problems.length, value: formatCount(preview.problems.length) })}>
              <DividerRows kind="log" aria-label={t("problems")}>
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
            </Notice>
          )}
          {valid && (
            <Text as="p" role="status">
              {preview.unchanged ? t("thisWorkspaceAlreadyHoldsThisExactPackImporting")
                : t("importSummary", { value: preview.requirements.length, second: preview.name, third: preview.edition })}
            </Text>
          )}
        </FormSection>
      )}
    </FormDrawer>
  );
}
