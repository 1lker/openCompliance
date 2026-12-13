import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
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
import { Facts, InlineFacts, InlineRow, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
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

const RULE_TITLES = new Map<string, string>(MANUAL_RULES.map((rule) => [rule.id, rule.title]));

function ruleTitle(ruleId: string): string {
  return RULE_TITLES.get(ruleId) ?? ruleId;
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
  const targetCell = (record: BitbucketManualEvidenceRecord) => (
    <TightStack>
      <Text weight="semibold">{ruleTitle(record.ruleId)}</Text>
      <InlineFacts
        items={[
          <MachineText key="target" type="supporting" color="secondary">{record.targetName}</MachineText>,
          record.productionBranch ? `Branch: ${record.productionBranch}` : null,
        ]}
      />
    </TightStack>
  );

  const evidenceCell = (record: BitbucketManualEvidenceRecord) => (
    <TightStack>
      <Text>{record.title}</Text>
      <InlineFacts
        items={[
          `Custodian: ${record.custodianRef}`,
          <Fragment key="date-wrap">Evidence date <DateText value={record.evidenceDate} /></Fragment>,
          record.evidenceDocumentId !== null
            ? record.evidenceDocumentVersion !== null
              ? `Document #${record.evidenceDocumentId} v${record.evidenceDocumentVersion}`
              : `Document #${record.evidenceDocumentId}`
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
      header: "Manual evidence",
      width: proportional(1),
      renderCell: (record) => (
        <TightStack>
          {targetCell(record)}
          {evidenceCell(record)}
          <InlineRow>
            <CheckResultBadge result={toOutcome(record.outcome)} />
            <Text type="supporting" color="secondary">
              Recorded <DateText value={record.recordedAt} withTime />
            </Text>
          </InlineRow>
        </TightStack>
      ),
    },
  ];

  const columns: TableColumn<BitbucketManualEvidenceRecord>[] = [
    { key: "target", header: "Check and target", width: proportional(1.4, { minWidth: 0 }), renderCell: targetCell },
    { key: "evidence", header: "Evidence", width: proportional(1.8, { minWidth: 0 }), renderCell: evidenceCell },
    {
      key: "outcome",
      header: "Outcome",
      width: pixel(CHECK_RESULT_COLUMN_WIDTH),
      renderCell: (record) => <CheckResultBadge result={toOutcome(record.outcome)} />,
    },
    {
      key: "recordedAt",
      header: "Recorded",
      width: proportional(0.9, { minWidth: 0 }),
      renderCell: (record) => <DateText value={record.recordedAt} withTime />,
    },
  ];

  return (
    <Region
      title="Manual evidence"
      description="Settings screenshots and custodian records for the three Bitbucket Cloud checks that require admin-only scopes or have no read-only API."
      actions={canRecord && connected ? (
        <Button label="Record manual evidence" variant="secondary" onClick={onOpenRecord} />
      ) : undefined}
    >
      {records.length === 0 ? (
        <EmptyState
          headingLevel={3}
          isCompact
          title="No manual evidence recorded"
          description={
            connected
              ? "Record manual evidence for production branch restrictions, required merge approvals, or workspace two-step verification."
              : "Connect a Bitbucket Cloud workspace to record manual evidence."
          }
        />
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Manual evidence"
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

  const repoError = !isWorkspaceRule && !repositoryUuid ? "Choose a repository." : undefined;
  const branchError = !isWorkspaceRule
    ? trimmedBranch.length === 0
      ? "Enter the production branch covered by this evidence."
      : !isValidBranchName(trimmedBranch)
        ? "Enter a valid Git branch name without spaces or '..'."
        : undefined
    : undefined;
  const titleError = trimmedTitle.length === 0
    ? "Enter an evidence title."
    : codePointLength(trimmedTitle) > TITLE_MAX
      ? `Use up to ${TITLE_MAX} characters.`
      : undefined;
  const dateError = !dateString ? "Choose the date the evidence was captured." : undefined;
  const custodianError = trimmedCustodian.length === 0
    ? "Enter a custodian reference."
    : codePointLength(trimmedCustodian) > TITLE_MAX
      ? `Use up to ${TITLE_MAX} characters.`
      : undefined;

  const outcomeError = outcome === null ? "Choose the outcome this evidence shows." : undefined;

  const docIdError = sourceMode === "document" && (parsedDocId === null || !Number.isSafeInteger(parsedDocId))
    ? "Enter a positive Evidence document ID."
    : undefined;
  const docVersionError = sourceMode === "document" && parsedDocVersion !== null && (Number.isNaN(parsedDocVersion) || !Number.isSafeInteger(parsedDocVersion))
    ? "Enter a positive document version number, or leave blank for the latest version."
    : undefined;
  const digestError = sourceMode === "digest"
    ? trimmedDigest.length === 0
      ? "Enter the SHA-256 digest (sha256:<64 lowercase hex characters>)."
      : !isValidSha256Digest(trimmedDigest)
        ? "Use sha256: followed by 64 lowercase hexadecimal characters."
        : undefined
    : trimmedDigest.length > 0 && !isValidSha256Digest(trimmedDigest)
      ? "Use sha256: followed by 64 lowercase hexadecimal characters."
      : undefined;
  const notesError = codePointLength(trimmedNotes) > SHORT_REASON_MAX
    ? `Use up to ${SHORT_REASON_MAX.toLocaleString("en-US")} characters.`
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

  const dirty = ruleId !== defaultRule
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
      title="Record manual evidence"
      subtitle="Records settings-page evidence for an admin-only Bitbucket Cloud check."
      submitLabel="Record manual evidence"
      isSubmitting={busy}
      isDirty={dirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Selector
        label="Check"
        value={ruleId}
        isDisabled={busy}
        options={MANUAL_RULES.map((rule) => ({
          value: rule.id,
          label: rule.title,
          description: rule.scope === "workspace" ? "Workspace setting" : "Repository production branch setting",
        }))}
        onChange={(value) => setRuleId(value as ManualRuleId)}
      />
      {isWorkspaceRule ? (
        <Facts placement="stack">
          <MetadataListItem label="Workspace">
            <MachineText>{bbWorkspace}</MachineText>
          </MetadataListItem>
        </Facts>
      ) : (
        <>
          <Selector
            label="Repository"
            value={repositoryUuid || undefined}
            isDisabled={busy}
            options={repositories.map((repo) => ({
              value: repo.repositoryUuid,
              label: repo.fullName,
              description: repo.productionBranch ? `Production branch: ${repo.productionBranch}` : undefined,
            }))}
            onChange={handleRepositoryChange}
            status={submitted && repoError ? { type: "error", message: repoError } : undefined}
          />
          <TextInput
            label="Production branch"
            type="text"
            description="Production branch shown in the Bitbucket Cloud branch restrictions settings."
            value={productionBranch}
            onChange={setProductionBranch}
            isDisabled={busy}
            status={submitted && branchError ? { type: "error", message: branchError } : undefined}
          />
        </>
      )}
      <TextInput
        label="Title"
        type="text"
        description={`Short description of the screenshot or export (up to ${TITLE_MAX} characters).`}
        value={title}
        onChange={setTitle}
        isDisabled={busy}
        status={submitted && titleError ? { type: "error", message: titleError } : undefined}
      />
      <DateField
        label="Evidence date"
        value={evidenceDate}
        onChange={setEvidenceDate}
        isDisabled={busy}
        status={submitted && dateError ? { type: "error", message: dateError } : undefined}
      />
      <TextInput
        label="Custodian reference"
        type="text"
        description={`Who captured or exported this evidence, or its ticket reference (up to ${TITLE_MAX} characters).`}
        value={custodianRef}
        onChange={setCustodianRef}
        isDisabled={busy}
        status={submitted && custodianError ? { type: "error", message: custodianError } : undefined}
      />
      <Selector
        label="Outcome"
        value={outcome ?? undefined}
        isDisabled={busy}
        status={submitted && outcomeError ? { type: "error", message: outcomeError } : undefined}
        options={[
          { value: "passed", label: "Passed" },
          { value: "failed", label: "Failed" },
          { value: "insufficient_evidence", label: "Insufficient evidence" },
        ]}
        onChange={(value) => setOutcome(value as BitbucketManualEvidenceOutcome)}
      />
      <RadioList
        label="Evidence source"
        value={sourceMode}
        isDisabled={busy}
        onChange={(value) => setSourceMode(value as EvidenceSourceMode)}
      >
        <RadioListItem
          value="document"
          label="Uploaded Evidence document"
          description="Pin an uploaded screenshot or export in Evidence documents; the server verifies its content digest."
        />
        <RadioListItem
          value="digest"
          label="External reference with SHA-256 digest"
          description="Supply the sha256:<64 hex> digest of an externally stored artifact."
        />
      </RadioList>
      {sourceMode === "document" ? (
        <>
          <TextInput
            label="Evidence document ID"
            type="text"
            inputMode="numeric"
            description="Numeric ID of the uploaded Evidence document in this workspace."
            value={documentIdText}
            onChange={setDocumentIdText}
            isDisabled={busy}
            status={submitted && docIdError ? { type: "error", message: docIdError } : undefined}
          />
          <TextInput
            label="Document version"
            type="text"
            inputMode="numeric"
            isOptional
            description="Optional version number to pin; defaults to the latest uploaded version."
            value={documentVersionText}
            onChange={setDocumentVersionText}
            isDisabled={busy}
            status={submitted && docVersionError ? { type: "error", message: docVersionError } : undefined}
          />
          <TextInput
            label="Expected SHA-256 digest"
            type="text"
            isOptional
            description="Optional sha256:<64 lowercase hex> digest verified against the pinned document version's content digest."
            value={digestText}
            onChange={setDigestText}
            isDisabled={busy}
            status={submitted && digestError ? { type: "error", message: digestError } : undefined}
          />
        </>
      ) : (
        <TextInput
          label="SHA-256 digest"
          type="text"
          description="Format: sha256:<64 lowercase hexadecimal characters>."
          value={digestText}
          onChange={setDigestText}
          isDisabled={busy}
          status={submitted && digestError ? { type: "error", message: digestError } : undefined}
        />
      )}
      <TextArea
        label="Notes"
        isOptional
        description={`Optional context for reviewers (up to ${SHORT_REASON_MAX.toLocaleString("en-US")} characters).`}
        value={notes}
        onChange={setNotes}
        rows={3}
        maxLength={SHORT_REASON_MAX}
        isDisabled={busy}
        status={submitted && notesError ? { type: "error", message: notesError } : undefined}
      />
    </FormDrawer>
  );
}
