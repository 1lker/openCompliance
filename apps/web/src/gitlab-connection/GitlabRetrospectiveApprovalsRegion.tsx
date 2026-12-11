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
  const narrowColumns: TableColumn<SessionRetrospectiveApproval>[] = [{
    key: "approval",
    header: "Retrospective approval",
    width: proportional(1),
    renderCell: (item) => (
      <TightStack>
        <MachineText>{`${item.projectPath} !${item.mergeRequestIid}`}</MachineText>
        <Text type="supporting" color="secondary">
          {item.receipt.approverGitlabUsername ? `@${item.receipt.approverGitlabUsername}` : "Verified approver"}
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
      header: "Merge request",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (item) => (
        <MachineText><BreakAtSeparators value={`${item.projectPath} !${item.mergeRequestIid}`} /></MachineText>
      ),
    },
    {
      key: "approver",
      header: "Approver",
      width: proportional(1.1, { minWidth: 0 }),
      renderCell: (item) => (
        <TightStack>
          <MachineText>
            {item.receipt.approverGitlabUsername
              ? <BreakAtSeparators value={`@${item.receipt.approverGitlabUsername}`} />
              : "Verified approver"}
          </MachineText>
          {item.receipt.approverEmail && (
            <Text type="supporting" color="secondary"><BreakAtSeparators value={item.receipt.approverEmail} /></Text>
          )}
        </TightStack>
      ),
    },
    {
      key: "approvedAt",
      header: "Approved at",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (item) => <DateText value={item.receipt.approvedAt} withTime />,
    },
    {
      key: "reason",
      header: "Reason",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (item) => <Text>{item.receipt.reason}</Text>,
    },
  ];

  return (
    <Region
      title="Retrospective approvals"
      description="Record independent post-merge approval for an emergency-labeled GitLab merge request. The server stamps the approval time in UTC and rejects unknown project identities or self-approval."
      actions={canRecord && connected ? (
        <Button
          label="Record retrospective approval"
          variant="secondary"
          isDisabled={busy || projects.length === 0}
          onClick={onOpenDrawer}
        />
      ) : undefined}
    >
      {!connected ? (
        <Text color="secondary">Connect GitLab to record retrospective approvals for emergency merge requests.</Text>
      ) : projects.length === 0 ? (
        <Text color="secondary">Discover and select a GitLab project above before recording a retrospective approval.</Text>
      ) : approvals.length === 0 ? (
        <Text color="secondary">
          No retrospective approvals recorded in this session yet. Recorded receipts are stored on the server and evaluated on the next collection run.
        </Text>
      ) : (
        <RegisterTable
          kind="log"
          aria-label="Recorded retrospective approvals"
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
    ? "Enter a positive whole merge request IID."
    : undefined;
  const usernameFieldError = approverError
    || (submitted && trimmedApprover.length === 0
      ? "Enter the approver's GitLab username."
      : submitted && !approverValid
        ? "Enter a valid GitLab username (letters, digits, '.', '_' or '-', starting and ending with a letter or digit)."
        : undefined);
  const reasonFieldError = submitted && reasonLength === 0
    ? "Enter a reason for the retrospective approval."
    : submitted && reasonLength > TEXT_MAX
      ? `Use ${TEXT_MAX.toLocaleString("en-US")} characters or fewer.`
      : undefined;

  const disabledReason = !selectedProject
    ? "Choose a GitLab project."
    : parsedMrIid === null
      ? "Enter the merge request IID."
      : trimmedApprover.length === 0
        ? "Enter the approver's GitLab username."
        : !approverValid
          ? "Enter a well-formed GitLab username."
          : reasonLength === 0
            ? "Enter a reason for the retrospective approval."
            : reasonLength > TEXT_MAX
              ? `Use ${TEXT_MAX.toLocaleString("en-US")} characters or fewer.`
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
      title="Record retrospective approval"
      subtitle="The server stamps the approval timestamp in UTC. Approval time cannot be backdated."
      size="wide"
      submitLabel="Record approval"
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Selector
        label="GitLab project"
        value={projectIdText}
        isRequired
        isDisabled={busy}
        description="Projects discovered on this GitLab connection."
        options={orderedProjects.map((project) => ({
          value: String(project.projectId),
          label: project.pathWithNamespace,
          description: project.decision === "selected"
            ? "Selected"
            : project.decision === "out_of_scope"
              ? "Out of scope"
              : "Not decided",
        }))}
        onChange={(value) => { if (value) setProjectIdText(value); }}
      />

      <TextInput
        label="Merge request IID"
        type="text"
        inputMode="numeric"
        placeholder="42"
        description="Numeric merge request IID shown as !42 in GitLab."
        value={mrIidText}
        onChange={setMrIidText}
        isDisabled={busy}
        status={mrError ? { type: "error", message: mrError } : undefined}
      />

      <TextInput
        label="GitLab username"
        type="text"
        placeholder="reviewer-handle"
        description="GitLab username of the project member who approved this emergency change (must be read by the connector and not the merge request author)."
        value={approverUsername}
        onChange={(value) => {
          setApproverUsername(value);
          if (approverError) onClearApproverError();
        }}
        isDisabled={busy}
        status={usernameFieldError ? { type: "error", message: usernameFieldError } : undefined}
      />

      <TextArea
        label="Reason"
        description={`Explain the emergency change review (up to ${TEXT_MAX.toLocaleString("en-US")} characters).`}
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
