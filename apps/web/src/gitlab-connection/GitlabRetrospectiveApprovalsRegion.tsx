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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const narrowColumns: TableColumn<SessionRetrospectiveApproval>[] = [{
    key: "approval",
    header: tProvider("providers.common.retrospectiveApproval"),
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <MachineText>{`${item.projectPath} !${item.mergeRequestIid}`}</MachineText>
        <Text type="supporting" color="secondary">
          {item.receipt.approverGitlabUsername ? `@${item.receipt.approverGitlabUsername}` : tProvider("providers.gitlab.verifiedApprover")}
          {" · "}
          <DateText value={item.receipt.approvedAt} withTime />
        </Text>
        <Text>{item.receipt.reason}</Text>
      </TightStack>
    ),
  }];

  const columns: TableColumn<SessionRetrospectiveApproval>[] = [
    {
      key: "mergeRequest",
      header: tProvider("providers.gitlab.mergeRequest"),
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (item) => (
        <MachineText><BreakAtSeparators value={`${item.projectPath} !${item.mergeRequestIid}`} /></MachineText>
      ),
    },
    {
      key: "approver",
      header: tProvider("providers.common.approver"),
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => (
        <TightStack>
          <MachineText>
            {item.receipt.approverGitlabUsername
              ? <BreakAtSeparators value={`@${item.receipt.approverGitlabUsername}`} />
              : tProvider("providers.gitlab.verifiedApprover")}
          </MachineText>
          {item.receipt.approverEmail && (
            <Text type="supporting" color="secondary"><BreakAtSeparators value={item.receipt.approverEmail} /></Text>
          )}
        </TightStack>
      ),
    },
    {
      key: "approvedAt",
      header: tProvider("providers.gitlab.approvedAt"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (item) => <DateText value={item.receipt.approvedAt} withTime />,
    },
    {
      key: "reason",
      header: tProvider("providers.common.reason"),
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (item) => <Text>{item.receipt.reason}</Text>,
    },
  ];

  return (
    <Region
      title={tProvider("providers.common.retrospectiveApprovals")}
      description={tProvider("providers.gitlab.recordIndependentPostMergeApprovalForAnEmergency")}
      actions={canRecord && connected ? (
        <Button
          label={tProvider("providers.common.recordRetrospectiveApproval")}
          variant="secondary"
          isDisabled={busy || projects.length === 0}
          onClick={onOpenDrawer}
        />
      ) : undefined}
    >
      {!connected ? (
        <Text color="secondary">{tProvider("providers.gitlab.connectGitLabToRecordRetrospectiveApprovalsForEmergency")}</Text>
      ) : projects.length === 0 ? (
        <Text color="secondary">{tProvider("providers.gitlab.discoverAndSelectAGitLabProjectAboveBefore")}</Text>
      ) : approvals.length === 0 ? (
        <Text color="secondary">
          {tProvider("providers.gitlab.noRetrospectiveApprovalsRecordedInThisSessionYet")}
        </Text>
      ) : (
        <RegisterTable
          kind="log"
          aria-label={tProvider("providers.gitlab.recordedRetrospectiveApprovals")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
  const [submitted, setSubmitted] = useState(false);

  const selectedProject = orderedProjects.find((project) => String(project.projectId) === projectIdText);
  const parsedMrIid = positiveInteger(mrIidText);
  const trimmedApprover = approverUsername.trim();
  const approverValid = isValidGitlabUsername(trimmedApprover);
  const trimmedReason = reason.trim();
  const reasonLength = codePointLength(trimmedReason);

  const mrError = submitted && parsedMrIid === null
    ? tProvider("providers.gitlab.enterAPositiveWholeMergeRequestIID")
    : undefined;
  const usernameFieldError = approverError
    || (submitted && trimmedApprover.length === 0
      ? tProvider("providers.gitlab.enterTheApproverSGitLabUsername")
      : submitted && !approverValid
        ? tProvider("providers.gitlab.enterAValidGitLabUsernameLettersDigitsOr")
        : undefined);
  const reasonFieldError = submitted && reasonLength === 0
    ? tProvider("providers.gitlab.enterAReasonForTheRetrospectiveApproval")
    : submitted && reasonLength > TEXT_MAX
      ? tProvider("providers.gitlab.useCharactersOrFewer", { v0: formatNumber(TEXT_MAX) })
      : undefined;

  const disabledReason = !selectedProject
    ? tProvider("providers.gitlab.chooseAGitLabProject")
    : parsedMrIid === null
      ? tProvider("providers.gitlab.enterTheMergeRequestIID")
      : trimmedApprover.length === 0
        ? tProvider("providers.gitlab.enterTheApproverSGitLabUsername")
        : !approverValid
          ? tProvider("providers.gitlab.enterAWellFormedGitLabUsername")
          : reasonLength === 0
            ? tProvider("providers.gitlab.enterAReasonForTheRetrospectiveApproval")
            : reasonLength > TEXT_MAX
              ? tProvider("providers.gitlab.useCharactersOrFewer", { v0: formatNumber(TEXT_MAX) })
              : undefined;

  const isDirty = projectIdText !== defaultProjectId
    || mrIidText.trim() !== ""
    || trimmedApprover !== ""
    || trimmedReason !== "";

  function handleSubmit() {
    setSubmitted(true);
    if (!selectedProject || parsedMrIid === null || !approverValid || reasonLength === 0 || reasonLength > TEXT_MAX || busy) {
      return;
    }
    onSubmit(
      {
        projectId: selectedProject.projectId,
        mergeRequestIid: parsedMrIid,
        approverGitlabUsername: trimmedApprover,
        reason: trimmedReason,
      },
      selectedProject.pathWithNamespace,
    );
  }

  return (
    <FormDrawer
      isOpen
      title={tProvider("providers.common.recordRetrospectiveApproval")}
      subtitle={tProvider("providers.gitlab.theServerStampsTheApprovalTimestampInUTC")}
      size="wide"
      submitLabel={tProvider("providers.common.recordApproval")}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Selector
        label={tProvider("providers.gitlab.gitlabProject")}
        value={projectIdText}
        isRequired
        isDisabled={busy}
        description={tProvider("providers.gitlab.projectsDiscoveredOnThisGitLabConnection")}
        options={orderedProjects.map((project) => ({
          value: String(project.projectId),
          label: project.pathWithNamespace,
          description: project.decision === "selected"
            ? tProvider("providers.gitlab.selected2")
            : project.decision === "out_of_scope"
              ? tProvider("providers.common.outOfScope")
              : tProvider("providers.common.notDecided"),
        }))}
        onChange={(value) => { if (value) setProjectIdText(value); }}
      />

      <TextInput
        label={tProvider("providers.gitlab.mergeRequestIID")}
        type="text"
        inputMode="numeric"
        placeholder="42"
        description={tProvider("providers.gitlab.numericMergeRequestIIDShownAs42In")}
        value={mrIidText}
        onChange={setMrIidText}
        isDisabled={busy}
        status={mrError ? { type: "error", message: mrError } : undefined}
      />

      <TextInput
        label={tProvider("providers.gitlab.gitlabUsername")}
        type="text"
        placeholder={tProvider("providers.gitlab.reviewerHandle")}
        description={tProvider("providers.gitlab.gitlabUsernameOfTheProjectMemberWhoApproved")}
        value={approverUsername}
        onChange={(value) => {
          setApproverUsername(value);
          if (approverError) onClearApproverError();
        }}
        isDisabled={busy}
        status={usernameFieldError ? { type: "error", message: usernameFieldError } : undefined}
      />

      <TextArea
        label={tProvider("providers.common.reason")}
        description={tProvider("providers.gitlab.explainTheEmergencyChangeReviewUpToCharacters", { v0: formatNumber(TEXT_MAX) })}
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
        status={reasonFieldError ? { type: "error", message: reasonFieldError } : undefined}
      />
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
