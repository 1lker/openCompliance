import { ApprovalLink, ApprovalLinkField, isApprovalLinkValid } from "../connectors/ApprovalLinkField";
import { formatNumber } from "../i18n";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import {
  isValidGitlabUsername,
  type GitlabProjectRecord,
  type GitlabRetrospectiveApprovalRequest,
} from "./transport";
import type { SessionRetrospectiveApproval } from "./useGitlabConnection";

function positiveInteger(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^[1-9][0-9]*$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) && value > 0 ? value : null;
}

export function GitlabRetrospectiveApprovalsRegion({
  connected,
  canRecord,
  projects,
  approvals,
  busy,
  onOpenDrawer,
}: {
  connected: boolean;
  canRecord: boolean;
  projects: readonly GitlabProjectRecord[];
  approvals: readonly SessionRetrospectiveApproval[];
  busy: boolean;
  onOpenDrawer: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const recorded = ({ receipt, projectPath, mergeRequestIid }: SessionRetrospectiveApproval) => (
    <>
      {receipt.recordedByName && (
        <Text type="supporting" color="secondary">{t("providers.github.recordedBy")} {receipt.recordedByName}</Text>
      )}
      <ApprovalLink url={receipt.approvalUrl} change={`${projectPath} !${mergeRequestIid}`} />
    </>
  );
  const narrowColumns: TableColumn<SessionRetrospectiveApproval>[] = [{
    key: "approval",
    header: t("providers.common.retrospectiveApproval"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <MachineText>{`${item.projectPath} !${item.mergeRequestIid}`}</MachineText>
        <Text type="supporting" color="secondary">
          {item.receipt.approverGitlabUsername ? `@${item.receipt.approverGitlabUsername}` : t("providers.gitlab.approverNotNamed")}
          {" · "}
          <DateText value={item.receipt.approvedAt} withTime />
        </Text>
        <Text>{item.receipt.reason}</Text>
        {recorded(item)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<SessionRetrospectiveApproval>[] = [
    {
      key: "mergeRequest",
      header: t("providers.gitlab.mergeRequest"),
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (item) => (
        <MachineText><BreakAtSeparators value={`${item.projectPath} !${item.mergeRequestIid}`} /></MachineText>
      ),
    },
    {
      key: "approver",
      header: t("providers.common.approver"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => (
        <TightStack>
          <MachineText>
            {item.receipt.approverGitlabUsername
              ? <BreakAtSeparators value={`@${item.receipt.approverGitlabUsername}`} />
              : t("providers.gitlab.approverNotNamed")}
          </MachineText>
          {item.receipt.approverEmail && (
            <Text type="supporting" color="secondary"><BreakAtSeparators value={item.receipt.approverEmail} /></Text>
          )}
          {recorded(item)}
        </TightStack>
      ),
    },
    {
      key: "approvedAt",
      header: t("providers.gitlab.approvedAt"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (item) => <DateText value={item.receipt.approvedAt} withTime />,
    },
    {
      key: "reason",
      header: t("providers.common.reason"),
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (item) => <Text>{item.receipt.reason}</Text>,
    },
  ];

  return (
    <Region
      title={t("providers.common.retrospectiveApprovals")}
      description={t("providers.gitlab.recordIndependentPostMergeApprovalForAnEmergency")}
      actions={canRecord && connected ? (
        <Button
          label={t("providers.common.recordRetrospectiveApproval")}
          variant="secondary"
          isDisabled={busy || projects.length === 0}
          onClick={onOpenDrawer}
        />
      ) : undefined}
    >
      {!connected ? (
        <Text color="secondary">{t("providers.gitlab.connectGitLabToRecordRetrospectiveApprovalsForEmergency")}</Text>
      ) : projects.length === 0 ? (
        <Text color="secondary">{t("providers.gitlab.discoverAndSelectAGitLabProjectAboveBefore")}</Text>
      ) : approvals.length === 0 ? (
        <Text color="secondary">
          {t("providers.gitlab.noRetrospectiveApprovalsRecordedInThisSessionYet")}
        </Text>
      ) : (
        <RegisterTable
          kind="log"
          aria-label={t("providers.gitlab.recordedRetrospectiveApprovals")}
          data={approvals}
          idKey="key"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
    </Region>
  );
}

function GitlabRetrospectiveApprovalDrawerInner({
  projects,
  busy,
  error,
  approverError,
  onClearApproverError,
  onSubmit,
  onClose,
}: {
  projects: readonly GitlabProjectRecord[];
  busy: boolean;
  error: string;
  approverError: string;
  onClearApproverError: () => void;
  onSubmit: (request: GitlabRetrospectiveApprovalRequest, projectPath: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const orderedProjects = [...projects].sort((a, b) => {
    const aSelected = a.decision === "selected" ? 0 : 1;
    const bSelected = b.decision === "selected" ? 0 : 1;
    if (aSelected !== bSelected) return aSelected - bSelected;
    return a.pathWithNamespace.localeCompare(b.pathWithNamespace);
  });

  const defaultProjectId = orderedProjects[0] ? String(orderedProjects[0].projectId) : "";
  const [projectIdText, setProjectIdText] = useState(defaultProjectId);
  const [mrIidText, setMrIidText] = useState("");
  const [approverUsername, setApproverUsername] = useState("");
  const [reason, setReason] = useState("");
  const [link, setLink] = useState("");
  const [submitted, setSubmitted] = useState(false);

  const selectedProject = orderedProjects.find((project) => String(project.projectId) === projectIdText);
  const parsedMrIid = positiveInteger(mrIidText);
  const trimmedApprover = approverUsername.trim();
  const approverValid = isValidGitlabUsername(trimmedApprover);
  const trimmedReason = reason.trim();
  const reasonLength = codePointLength(trimmedReason);

  const mrError = submitted && parsedMrIid === null
    ? t("providers.gitlab.enterAPositiveWholeMergeRequestIID")
    : undefined;
  const usernameFieldError = approverError
    || (submitted && trimmedApprover.length === 0
      ? t("providers.gitlab.enterTheApproverSGitLabUsername")
      : submitted && !approverValid
        ? t("providers.gitlab.enterAValidGitLabUsernameLettersDigitsOr")
        : undefined);
  const reasonFieldError = submitted && reasonLength === 0
    ? t("providers.gitlab.enterAReasonForTheRetrospectiveApproval")
    : submitted && reasonLength > TEXT_MAX
      ? t("providers.gitlab.useCharactersOrFewer", { v0: formatNumber(TEXT_MAX) })
      : undefined;


  const isDirty = projectIdText !== defaultProjectId
    || mrIidText.trim() !== ""
    || trimmedApprover !== ""
    || trimmedReason !== ""
    || link !== "";

  function handleSubmit() {
    setSubmitted(true);
    if (!selectedProject || parsedMrIid === null || !approverValid || reasonLength === 0 || reasonLength > TEXT_MAX || !isApprovalLinkValid(link) || busy) {
      return;
    }
    onSubmit(
      {
        projectId: selectedProject.projectId,
        mergeRequestIid: parsedMrIid,
        approverGitlabUsername: trimmedApprover,
        reason: trimmedReason,
        approvalUrl: link.trim() || null,
      },
      selectedProject.pathWithNamespace,
    );
  }

  return (
    <FormDrawer
      isOpen
      title={t("providers.common.recordRetrospectiveApproval")}
      size="wide"
      submitLabel={t("providers.common.recordApproval")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <FormSection title={t("providers.common.mergeRequest")}>
      <Selector
        label={t("providers.gitlab.gitlabProject")} status={submitted && !selectedProject ? { type: "error", message: t("providers.gitlab.chooseAGitLabProject") } : undefined}
        value={projectIdText}
        isRequired
        isDisabled={busy}
        options={orderedProjects.map((project) => ({
          value: String(project.projectId),
          label: project.pathWithNamespace,
          description: project.decision === "selected"
            ? t("providers.gitlab.selected2")
            : project.decision === "out_of_scope"
              ? t("providers.common.outOfScope")
              : t("providers.common.notDecided"),
        }))}
        onChange={(value) => { if (value) setProjectIdText(value); }}
      />

      <TextInput
        label={t("providers.gitlab.mergeRequestIID")}
        type="text"
        inputMode="numeric"
        placeholder="42"
        labelTooltip={t("providers.gitlab.numericMergeRequestIIDShownAs42In")}
        value={mrIidText}
        onChange={setMrIidText}
        isDisabled={busy}
        status={mrError ? { type: "error", message: mrError } : undefined}
      />

      </FormSection>
      <FormSection title={t("providers.common.approval")} description={t("providers.gitlab.theServerStampsTheApprovalTimestampInUTC")}>
      <TextInput
        label={t("providers.gitlab.gitlabUsername")}
        type="text"
        placeholder={t("providers.gitlab.reviewerHandle")}
        labelTooltip={t("providers.gitlab.gitlabUsernameOfTheProjectMemberWhoApproved")}
        value={approverUsername}
        onChange={(value) => {
          setApproverUsername(value);
          if (approverError) onClearApproverError();
        }}
        isDisabled={busy}
        status={usernameFieldError ? { type: "error", message: usernameFieldError } : undefined}
      />

      <TextArea
        label={t("providers.common.reason")}
        labelTooltip={t("providers.gitlab.explainTheEmergencyChangeReviewUpToCharacters", { v0: formatNumber(TEXT_MAX) })}
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        status={reasonFieldError ? { type: "error", message: reasonFieldError } : undefined}
      />
      <ApprovalLinkField value={link} onChange={setLink} isDisabled={busy} submitted={submitted} />
      </FormSection>
    </FormDrawer>
  );
}

export function GitlabRetrospectiveApprovalDrawer({
  isOpen,
  projects,
  busy,
  error,
  approverError,
  onClearApproverError,
  onSubmit,
  onClose,
}: {
  isOpen: boolean;
  projects: readonly GitlabProjectRecord[];
  busy: boolean;
  error: string;
  approverError: string;
  onClearApproverError: () => void;
  onSubmit: (request: GitlabRetrospectiveApprovalRequest, projectPath: string) => void;
  onClose: () => void;
}) {
  return (
    <OverlayPresence value={isOpen}>
      <GitlabRetrospectiveApprovalDrawerInner
        projects={projects}
        busy={busy}
        error={error}
        approverError={approverError}
        onClearApproverError={onClearApproverError}
        onSubmit={onSubmit}
        onClose={onClose}
      />
    </OverlayPresence>
  );
}
