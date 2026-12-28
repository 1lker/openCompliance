import { formatNumber } from "../i18n";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Fragment, useState } from "react";
import { isCheckStatus } from "../api";
import { isControlDate } from "../controls/transport";
import { codePointLength } from "../shared/decoders";
import { SHORT_REASON_MAX, TITLE_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { EmptyState, Facts, InlineFacts, InlineRow, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CHECK_RESULT_COLUMN_WIDTH, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { truncateMiddle } from "../ui/truncate";
import {
  MANUAL_RULES,
  isValidBranchName,
  isValidSha256Digest,
  type BitbucketManualEvidenceOutcome,
  type BitbucketManualEvidenceRecord,
  type BitbucketManualEvidenceRequest,
  type BitbucketRepositoryView,
  type ManualRuleId,
} from "./transport";

const RULE_TITLES = () => new Map<string, string>(MANUAL_RULES.map((rule) => [rule.id, rule.title]));

function ruleTitle(ruleId: string): string {
  return RULE_TITLES().get(ruleId) ?? ruleId;
}

function toOutcome(outcome: string): CheckResult {
  return isCheckStatus(outcome) ? outcome : "not_run";
}

function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}

/**
 * Latest manual evidence records for the three admin-only Bitbucket Cloud checks:
 * `bitbucket-production-branch-restricted`, `bitbucket-approvals-required-to-merge`,
 * and `bitbucket-workspace-2fa-required`.
 */
export function BitbucketManualEvidenceSection({
  records,
  canRecord,
  connected,
  onOpenRecord,
}: {
  records: readonly BitbucketManualEvidenceRecord[];
  canRecord: boolean;
  connected: boolean;
  onOpenRecord: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const targetCell = (record: BitbucketManualEvidenceRecord) => (
    <TightStack>
      <Text weight="semibold">{ruleTitle(record.ruleId)}</Text>
      <InlineFacts
        items={[
          <MachineText key="target" type="supporting" color="secondary">{record.targetName}</MachineText>,
          record.productionBranch ? t("providers.bitbucket.branch2", { v0: record.productionBranch }) : null,
        ]}
      />
    </TightStack>
  );

  const evidenceCell = (record: BitbucketManualEvidenceRecord) => (
    <TightStack>
      <Text>{record.title}</Text>
      <InlineFacts
        items={[
          t("providers.bitbucket.custodian", { v0: record.custodianRef }),
          <Fragment key="date-wrap">{t("providers.bitbucket.evidenceDate")} <DateText value={record.evidenceDate} /></Fragment>,
          record.evidenceDocumentId !== null
            ? record.evidenceDocumentVersion !== null
              ? t("providers.bitbucket.documentV", { v0: record.evidenceDocumentId, v1: record.evidenceDocumentVersion })
              : t("providers.bitbucket.document", { v0: record.evidenceDocumentId })
            : null,
        ]}
      />
      <MachineText type="supporting" color="secondary">{truncateMiddle(record.digest)}</MachineText>
      {record.notes && <Text color="secondary">{record.notes}</Text>}
    </TightStack>
  );

  const narrowColumns: TableColumn<BitbucketManualEvidenceRecord>[] = [
    {
      key: "evidence",
      header: t("providers.bitbucket.manualEvidence"),
      width: proportional(1),
      renderCell: (record) => (
        <TightStack>
          {targetCell(record)}
          {evidenceCell(record)}
          <InlineRow>
            <CheckResultBadge result={toOutcome(record.outcome)} />
            <Text type="supporting" color="secondary">
              {t("providers.common.recorded")} <DateText value={record.recordedAt} withTime />
            </Text>
          </InlineRow>
        </TightStack>
      ),
    },
  ];

  const columns: TableColumn<BitbucketManualEvidenceRecord>[] = [
    { key: "target", header: t("providers.bitbucket.checkAndTarget"), width: proportional(1.4, { minWidth: 0 }), renderCell: targetCell },
    { key: "evidence", header: t("providers.bitbucket.evidence"), width: proportional(1.8, { minWidth: 0 }), renderCell: evidenceCell },
    {
      key: "outcome",
      header: t("providers.common.outcome"),
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (record) => <CheckResultBadge result={toOutcome(record.outcome)} />,
    },
    {
      key: "recordedAt",
      header: t("providers.common.recorded"),
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (record) => <DateText value={record.recordedAt} withTime />,
    },
  ];

  return (
    <Region
      title={t("providers.bitbucket.manualEvidence")}
      description={t("providers.bitbucket.settingsScreenshotsAndCustodianRecordsForTheThree")}
      actions={canRecord && connected ? (
        <Button label={t("providers.bitbucket.recordManualEvidence")} variant="secondary" onClick={onOpenRecord} />
      ) : undefined}
    >
      {records.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={
            connected
              ? t("providers.bitbucket.recordManualEvidenceForProductionBranchRestrictionsRequired")
              : t("providers.bitbucket.connectABitbucketCloudWorkspaceToRecordManual")
          }
        >
          {t("providers.bitbucket.noManualEvidenceRecorded")}
        </EmptyState>
      ) : (
        <RegisterTable
          kind="records"
          aria-label={t("providers.bitbucket.manualEvidence")}
          data={records}
          idKey="id"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
    </Region>
  );
}

type EvidenceSourceMode = "document" | "digest";

/**
 * Wide form drawer for recording manual evidence for one of the three admin-only Bitbucket Cloud
 * rules, supporting either a pinned Open Compliance Evidence document (with optional version and
 * digest verification) or an external artifact identified by SHA-256 digest.
 */
export function ManualEvidenceDrawer({
  bbWorkspace,
  repositories,
  initialRepositoryUuid,
  busy,
  error,
  onSave,
  onClose,
}: {
  bbWorkspace: string;
  repositories: readonly BitbucketRepositoryView[];
  initialRepositoryUuid?: string;
  busy: boolean;
  error: string;
  onSave: (input: BitbucketManualEvidenceRequest) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const defaultRule: ManualRuleId = repositories.length > 0
    ? "bitbucket-production-branch-restricted"
    : "bitbucket-workspace-2fa-required";
  const initialRepo = repositories.find((repo) => repo.repositoryUuid === initialRepositoryUuid) ?? repositories[0];

  const [ruleId, setRuleId] = useState<ManualRuleId>(defaultRule);
  const [repositoryUuid, setRepositoryUuid] = useState(initialRepo?.repositoryUuid ?? "");
  const [productionBranch, setProductionBranch] = useState(
    initialRepo?.productionBranch ?? initialRepo?.mainBranch ?? "",
  );
  const [title, setTitle] = useState("");
  const [evidenceDate, setEvidenceDate] = useState<DateInputProps["value"]>(
    todayUtc() as DateInputProps["value"],
  );
  const [custodianRef, setCustodianRef] = useState("");
  const [outcome, setOutcome] = useState<BitbucketManualEvidenceOutcome | null>(null);
  const [sourceMode, setSourceMode] = useState<EvidenceSourceMode>("document");
  const [documentIdText, setDocumentIdText] = useState("");
  const [documentVersionText, setDocumentVersionText] = useState("");
  const [digestText, setDigestText] = useState("");
  const [notes, setNotes] = useState("");
  const [submitted, setSubmitted] = useState(false);

  const isWorkspaceRule = ruleId === "bitbucket-workspace-2fa-required";
  const dateString = isControlDate(evidenceDate) ? evidenceDate : "";
  const trimmedBranch = productionBranch.trim();
  const trimmedTitle = title.trim();
  const trimmedCustodian = custodianRef.trim();
  const trimmedDocId = documentIdText.trim();
  const trimmedDocVersion = documentVersionText.trim();
  const trimmedDigest = digestText.trim();
  const trimmedNotes = notes.trim();

  const parsedDocId = /^[1-9][0-9]*$/.test(trimmedDocId) ? Number(trimmedDocId) : null;
  const parsedDocVersion = trimmedDocVersion.length === 0
    ? null
    : (/^[1-9][0-9]*$/.test(trimmedDocVersion) ? Number(trimmedDocVersion) : Number.NaN);

  const repoError = !isWorkspaceRule && !repositoryUuid ? t("providers.common.chooseARepository") : undefined;
  const branchError = !isWorkspaceRule
    ? trimmedBranch.length === 0
      ? t("providers.bitbucket.enterTheProductionBranchCoveredByThisEvidence")
      : !isValidBranchName(trimmedBranch)
        ? t("providers.bitbucket.enterAValidGitBranchNameWithoutSpaces")
        : undefined
    : undefined;
  const titleError = trimmedTitle.length === 0
    ? t("providers.bitbucket.enterAnEvidenceTitle")
    : codePointLength(trimmedTitle) > TITLE_MAX
      ? t("providers.common.useUpToCharacters", { v0: TITLE_MAX })
      : undefined;
  const dateError = !dateString ? t("providers.bitbucket.chooseTheDateTheEvidenceWasCaptured") : undefined;
  const custodianError = trimmedCustodian.length === 0
    ? t("providers.bitbucket.enterACustodianReference")
    : codePointLength(trimmedCustodian) > TITLE_MAX
      ? t("providers.common.useUpToCharacters", { v0: TITLE_MAX })
      : undefined;

  const outcomeError = outcome === null ? t("providers.bitbucket.chooseTheOutcomeThisEvidenceShows") : undefined;

  const docIdError = sourceMode === "document" && (parsedDocId === null || !Number.isSafeInteger(parsedDocId))
    ? t("providers.bitbucket.enterAPositiveEvidenceDocumentID")
    : undefined;
  const docVersionError = sourceMode === "document" && parsedDocVersion !== null && (Number.isNaN(parsedDocVersion) || !Number.isSafeInteger(parsedDocVersion))
    ? t("providers.bitbucket.enterAPositiveDocumentVersionNumberOrLeave")
    : undefined;
  const digestError = sourceMode === "digest"
    ? trimmedDigest.length === 0
      ? t("providers.bitbucket.enterTheSHA256DigestSha25664Lowercase")
      : !isValidSha256Digest(trimmedDigest)
        ? t("providers.bitbucket.useSha256FollowedBy64LowercaseHexadecimalCharacters")
        : undefined
    : trimmedDigest.length > 0 && !isValidSha256Digest(trimmedDigest)
      ? t("providers.bitbucket.useSha256FollowedBy64LowercaseHexadecimalCharacters")
      : undefined;
  const notesError = codePointLength(trimmedNotes) > SHORT_REASON_MAX
    ? t("providers.common.useUpToCharacters", { v0: formatNumber(SHORT_REASON_MAX) })
    : undefined;

  const disabledReason = repoError
    ?? branchError
    ?? titleError
    ?? dateError
    ?? custodianError
    ?? outcomeError
    ?? docIdError
    ?? docVersionError
    ?? digestError
    ?? notesError;

  // Only what the member changed since the form opened counts, also in a field that opens filled in.
  const [opened] = useState({ repositoryUuid, trimmedBranch, dateString, sourceMode });
  const dirty = ruleId !== defaultRule
    || repositoryUuid !== opened.repositoryUuid
    || trimmedBranch !== opened.trimmedBranch
    || dateString !== opened.dateString
    || sourceMode !== opened.sourceMode
    || trimmedTitle.length > 0
    || trimmedCustodian.length > 0
    || trimmedDocId.length > 0
    || trimmedDocVersion.length > 0
    || trimmedDigest.length > 0
    || trimmedNotes.length > 0
    || outcome !== null;

  function handleRepositoryChange(nextUuid: string) {
    setRepositoryUuid(nextUuid);
    const matched = repositories.find((repo) => repo.repositoryUuid === nextUuid);
    if (matched) {
      setProductionBranch(matched.productionBranch ?? matched.mainBranch ?? "");
    }
  }

  function handleSubmit() {
    setSubmitted(true);
    if (busy || disabledReason || !dateString || outcome === null) return;
    const payload: BitbucketManualEvidenceRequest = {
      ruleId,
      targetId: isWorkspaceRule ? bbWorkspace : repositoryUuid,
      title: trimmedTitle,
      evidenceDate: dateString,
      custodianRef: trimmedCustodian,
      outcome,
      ...(!isWorkspaceRule ? { productionBranch: trimmedBranch } : {}),
      ...(sourceMode === "document" && parsedDocId !== null
        ? {
          evidenceDocumentId: parsedDocId,
          ...(parsedDocVersion !== null && !Number.isNaN(parsedDocVersion)
            ? { evidenceDocumentVersion: parsedDocVersion }
            : {}),
          ...(trimmedDigest.length > 0 ? { digest: trimmedDigest } : {}),
        }
        : { digest: trimmedDigest }),
      ...(trimmedNotes.length > 0 ? { notes: trimmedNotes } : {}),
    };
    onSave(payload);
  }

  return (
    <FormDrawer
      isOpen
      size="wide"
      title={t("providers.bitbucket.recordManualEvidence")}
      submitLabel={t("providers.bitbucket.recordManualEvidence")}
      isSubmitting={busy}
      isDirty={dirty}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <FormSection title={t("providers.bitbucket.check")} description={t("providers.bitbucket.recordsSettingsPageEvidenceForAnAdminOnly")}>
      <Selector
        label={t("providers.bitbucket.check")}
        isLabelHidden
        value={ruleId}
        isDisabled={busy}
        options={MANUAL_RULES.map((rule) => ({
          value: rule.id,
          label: rule.title,
          description: rule.scope === "workspace" ? t("providers.bitbucket.workspaceSetting") : t("providers.bitbucket.repositoryProductionBranchSetting"),
        }))}
        onChange={(value) => setRuleId(value as ManualRuleId)}
      />
      {isWorkspaceRule ? (
        <Facts placement="stack">
          <MetadataListItem label={t("providers.bitbucket.workspace")}>
            <MachineText>{bbWorkspace}</MachineText>
          </MetadataListItem>
        </Facts>
      ) : (
        <>
          <Selector
            label={t("providers.common.repository")}
            value={repositoryUuid || undefined}
            isDisabled={busy}
            options={repositories.map((repo) => ({
              value: repo.repositoryUuid,
              label: repo.fullName,
              description: repo.productionBranch ? t("providers.bitbucket.productionBranch2", { v0: repo.productionBranch }) : undefined,
            }))}
            onChange={handleRepositoryChange}
            status={submitted && repoError ? { type: "error", message: repoError } : undefined}
          />
          <TextInput
            label={t("providers.common.productionBranch")}
            type="text"
            labelTooltip={t("providers.bitbucket.productionBranchShownInTheBitbucketCloudBranch")}
            value={productionBranch}
            onChange={setProductionBranch}
            isDisabled={busy}
            status={submitted && branchError ? { type: "error", message: branchError } : undefined}
          />
        </>
      )}
      </FormSection>
      <FormSection title={t("providers.bitbucket.evidence")}>
      <TextInput
        label={t("providers.bitbucket.title")}
        type="text"
        labelTooltip={t("providers.bitbucket.shortDescriptionOfTheScreenshotOrExportUp", { v0: TITLE_MAX })}
        value={title}
        onChange={setTitle}
        isDisabled={busy}
        status={submitted && titleError ? { type: "error", message: titleError } : undefined}
      />
      <FieldPair>
      <DateField
        label={t("providers.bitbucket.evidenceDate")}
        utcSuffix={false}
        value={evidenceDate}
        onChange={setEvidenceDate}
        isDisabled={busy}
        status={submitted && dateError ? { type: "error", message: dateError } : undefined}
      />
      <Selector
        label={t("providers.common.outcome")} status={submitted && outcomeError ? { type: "error", message: outcomeError } : undefined}
        value={outcome ?? undefined}
        isDisabled={busy}
        options={[
          { value: "passed", label: t("providers.bitbucket.passed") },
          { value: "failed", label: t("providers.bitbucket.failed") },
          { value: "insufficient_evidence", label: t("providers.bitbucket.insufficientEvidence") },
        ]}
        onChange={(value) => setOutcome(value as BitbucketManualEvidenceOutcome)}
      />
      </FieldPair>
      <TextInput
        label={t("providers.bitbucket.custodianReference")}
        type="text"
        labelTooltip={t("providers.bitbucket.whoCapturedOrExportedThisEvidenceOrIts", { v0: TITLE_MAX })}
        value={custodianRef}
        onChange={setCustodianRef}
        isDisabled={busy}
        status={submitted && custodianError ? { type: "error", message: custodianError } : undefined}
      />
      <TextArea
        label={t("providers.bitbucket.notes")}
        isOptional
        labelTooltip={t("providers.bitbucket.optionalContextForReviewersUpToCharacters", { v0: formatNumber(SHORT_REASON_MAX) })}
        value={notes}
        onChange={setNotes}
        rows={3}
        maxLength={SHORT_REASON_MAX}
        isDisabled={busy}
        status={submitted && notesError ? { type: "error", message: notesError } : undefined}
      />
      </FormSection>
      <FormSection title={t("providers.common.source")}>
      <RadioList
        label={t("providers.bitbucket.evidenceSource")}
        value={sourceMode}
        isDisabled={busy}
        onChange={(value) => setSourceMode(value as EvidenceSourceMode)}
      >
        <RadioListItem
          value="document"
          label={t("providers.bitbucket.uploadedEvidenceDocument")}
          description={t("providers.bitbucket.pinAnUploadedScreenshotOrExportInEvidence")}
        />
        <RadioListItem
          value="digest"
          label={t("providers.bitbucket.externalReferenceWithSHA256Digest")}
          description={t("providers.bitbucket.supplyTheSha25664HexDigestOfAn")}
        />
      </RadioList>
      {sourceMode === "document" ? (
        <>
          <TextInput
            label={t("providers.bitbucket.evidenceDocumentID")}
            type="text"
            inputMode="numeric"
            labelTooltip={t("providers.bitbucket.numericIDOfTheUploadedEvidenceDocumentIn")}
            value={documentIdText}
            onChange={setDocumentIdText}
            isDisabled={busy}
            status={submitted && docIdError ? { type: "error", message: docIdError } : undefined}
          />
          <TextInput
            label={t("providers.bitbucket.documentVersion")}
            type="text"
            inputMode="numeric"
            isOptional
            labelTooltip={t("providers.bitbucket.optionalVersionNumberToPinDefaultsToThe")}
            value={documentVersionText}
            onChange={setDocumentVersionText}
            isDisabled={busy}
            status={submitted && docVersionError ? { type: "error", message: docVersionError } : undefined}
          />
          <TextInput
            label={t("providers.bitbucket.expectedSHA256Digest")}
            type="text"
            isOptional
            labelTooltip={t("providers.bitbucket.optionalSha25664LowercaseHexDigestVerifiedAgainst")}
            value={digestText}
            onChange={setDigestText}
            isDisabled={busy}
            status={submitted && digestError ? { type: "error", message: digestError } : undefined}
          />
        </>
      ) : (
        <TextInput
          label={t("providers.bitbucket.sha256Digest")}
          type="text"
          labelTooltip={t("providers.bitbucket.formatSha25664LowercaseHexadecimalCharacters")}
          value={digestText}
          onChange={setDigestText}
          isDisabled={busy}
          status={submitted && digestError ? { type: "error", message: digestError } : undefined}
        />
      )}
      </FormSection>
    </FormDrawer>
  );
}
