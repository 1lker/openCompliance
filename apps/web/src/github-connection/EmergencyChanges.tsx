import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { WorkspaceAccess } from "../api";
import { ApprovalLink, ApprovalLinkField, isApprovalLinkValid } from "../connectors/ApprovalLinkField";
import { formatNumber } from "../i18n";
import { isAuthError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { evidenceHref } from "../WorkspaceOverview";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, MachineText, PageFailure, Region, RegisterTable, TightStack } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import {
  approvalFailure,
  emergencyChangesQuery,
  recordApproval,
  type OpenEmergencyChange,
  type RecordedApproval,
} from "./emergencyApprovals";
import { repositoryTarget, RepositorySelect, type SelectedRepository } from "./RepositorySelect";
import { githubConnectionKeys } from "./queries";

const maxPullRequestNumber = 4_294_967_295;
/** Approvals the server lists at most, newest first. */
const listedApprovals = 50;

/** The change an approval is recorded for, when the drawer opens from its row. */
export type ApprovalTarget = { repositoryId: string; pullRequest: string };

type Row =
  | (OpenEmergencyChange & { key: string; kind: "open" })
  | (RecordedApproval & { key: string; kind: "approved" });

/** Emergency changes on the connection page; nothing is shown while there are none. */
export function EmergencyChangesRegion({ access, canRecord, onRecord }: {
  access: WorkspaceAccess;
  canRecord: boolean;
  onRecord: (target: ApprovalTarget) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const changes = useQuery(emergencyChangesQuery(access));
  const rows: Row[] = [
    ...(changes.data?.open ?? []).map((change) => ({ ...change, kind: "open" as const, key: `open-${change.repositoryId}-${change.pullRequest}` })),
    ...(changes.data?.approvals ?? []).map((approval) => ({ ...approval, kind: "approved" as const, key: `approved-${approval.repositoryId}-${approval.pullRequest}` })),
  ];
  if (!changes.isError && rows.length === 0) return null;

  const nameOf = (row: Row) => `${row.repository ?? t("providers.github.unlistedRepository")} #${row.pullRequest}`;
  const change = (row: Row) => {
    const name = nameOf(row);
    return (
      <TightStack>
        {row.kind === "open"
          ? <TextLink href={evidenceHref(row.checkId)}>{name}</TextLink>
          : <MachineText><BreakAtSeparators value={name} /></MachineText>}
        {row.kind === "approved" && <Text type="supporting" color="secondary">{row.reason}</Text>}
      </TightStack>
    );
  };
  const approval = (row: Row) => {
    if (row.kind === "approved") {
      return (
        <TightStack>
          <Text>{t("providers.common.approvedBy2", { v0: `@${row.approverLogin}` })}</Text>
          <Text type="supporting" color="secondary"><DateText value={row.approvedAt} withTime /></Text>
          <ApprovalLink url={row.approvalUrl} change={nameOf(row)} />
        </TightStack>
      );
    }
    return row.deadline
      ? <Text>{t("providers.github.approveBy")} <DateText value={row.deadline} withTime /></Text>
      : <Text>{t("providers.github.approvalWindowNotSet")}</Text>;
  };
  const last = (row: Row) => {
    if (row.kind === "approved") return <Person person={row.recordedBy} />;
    if (!canRecord || !row.deadline) return null;
    return (
      <Actions align="end">
        <Button
          label={t("providers.common.recordApproval")}
          aria-label={`${t("providers.common.recordApproval")}: ${row.repository ?? ""} #${row.pullRequest}`}
          variant="secondary"
          onClick={() => onRecord({ repositoryId: row.repositoryId, pullRequest: row.pullRequest })}
        />
      </Actions>
    );
  };

  const columns: TableColumn<Row>[] = [
    { key: "change", header: t("providers.common.pullRequest2"), width: proportional(1.6, { minWidth: 0 }), renderCell: change },
    { key: "approval", header: t("providers.common.approval"), width: proportional(1.2, { minWidth: 0 }), renderCell: approval },
    { key: "recordedBy", header: t("providers.github.recordedBy"), width: proportional(1, { minWidth: 0 }), renderCell: last },
  ];
  const narrowColumns: TableColumn<Row>[] = [{
    key: "change",
    header: t("providers.common.pullRequest2"),
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        {change(row)}
        {approval(row)}
        {row.kind === "approved" ? <Text>{t("providers.github.recordedBy")} <Person person={row.recordedBy} inline /></Text> : last(row)}
      </TightStack>
    ),
  }];

  return (
    <Region title={t("providers.github.emergencyChanges")} description={t("providers.github.emergencyChangesHint")}>
      {changes.isError && (
        <PageFailure
          kind={changes.data ? "refresh" : "load"}
          title={t("providers.github.couldNotLoadEmergencyChanges")}
          loadedAt={changes.data ? new Date(changes.dataUpdatedAt).toISOString() : undefined}
          isRetrying={changes.isFetching}
          onRetry={() => void changes.refetch()}
        />
      )}
      {rows.length > 0 && (
        <RegisterTable
          aria-label={t("providers.github.emergencyChanges")}
          data={rows}
          idKey="key"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
      {(changes.data?.approvals.length ?? 0) >= listedApprovals && (
        <Text type="supporting" color="secondary">{t("providers.github.latestApprovalsShown", { v0: formatNumber(listedApprovals) })}</Text>
      )}
    </Region>
  );
}

/** Records who approved an emergency change after the merge; the server reads both from GitHub and sets the time. */
export function RecordApprovalDrawer({ access, target, selected, onRecorded, onClose }: {
  access: WorkspaceAccess;
  target?: ApprovalTarget;
  selected: SelectedRepository[];
  onRecorded: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [chosen, setChosen] = useState(target?.repositoryId ?? "");
  const [number, setNumber] = useState(target?.pullRequest ?? "");
  const [approver, setApprover] = useState("");
  const [reason, setReason] = useState("");
  const [link, setLink] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [failure, setFailure] = useState<{ field?: "approver"; message: string }>();
  const recording = useMutation({
    mutationFn: recordApproval,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: githubConnectionKeys.emergencyChanges(access), exact: true });
      toast.done(t("providers.common.retrospectiveApprovalRecorded"));
      onRecorded();
      onClose();
    },
    onError: (error) => {
      if (!isAuthError(error)) setFailure(approvalFailure(error));
    },
  });
  const busy = recording.isPending;

  // The change's own repository, also once it is no longer selected: the server refuses it then,
  // and the approval never lands on another repository.
  const repositoryId = chosen || repositoryTarget(selected, chosen);
  const pullRequest = /^[0-9]+$/.test(number.trim()) ? Number(number.trim()) : 0;
  const isNumberValid = pullRequest > 0 && pullRequest <= maxPullRequestNumber;
  const login = approver.trim().replace(/^@/, "");
  const reasonLength = codePointLength(reason.trim());
  const isReasonValid = reasonLength > 0 && reasonLength <= TEXT_MAX;
  const approverError = failure?.field === "approver"
    ? failure.message
    : submitted && !login ? t("providers.github.enterTheApproverSGitHubUsername") : undefined;

  function submit() {
    setSubmitted(true);
    if (busy || !repositoryId || !isNumberValid || !login || !isReasonValid || !isApprovalLinkValid(link)) return;
    setFailure(undefined);
    recording.mutate({
      workspaceId: access.workspaceId, repositoryId, pullRequest, approverLogin: login, reason: reason.trim(),
      approvalUrl: link.trim() || null,
    });
  }

  return (
    <FormDrawer
      title={t("providers.common.recordRetrospectiveApproval")}
      submitLabel={t("providers.common.recordApproval")}
      isSubmitting={busy}
      isDirty={chosen !== (target?.repositoryId ?? "") || number !== (target?.pullRequest ?? "") || approver !== "" || reason !== "" || link !== ""}
      error={failure && !failure.field ? failure.message : undefined}
      onSubmit={submit}
      onClose={onClose}
    >
      <RepositorySelect
        selected={selected}
        value={chosen}
        onChange={setChosen}
        isDisabled={busy}
        error={submitted && !repositoryId ? t("providers.common.chooseARepository") : undefined}
      />
      <TextInput
        label={t("providers.common.pullRequestNumber")}
        type="text"
        inputMode="numeric"
        isRequired
        isDisabled={busy}
        value={number}
        onChange={setNumber}
        status={submitted && !isNumberValid ? { type: "error", message: t("providers.common.enterAPositivePullRequestNumber") } : undefined}
      />
      <TextInput
        label={t("providers.github.githubUsername")}
        type="text"
        isRequired
        isDisabled={busy}
        value={approver}
        onChange={(value) => {
          setApprover(value);
          if (failure?.field) setFailure(undefined);
        }}
        status={approverError ? { type: "error", message: approverError } : undefined}
      />
      <TextArea
        label={t("providers.common.reason")}
        labelTooltip={t("providers.common.whyThisEmergencyChangeWasApprovedRetrospectivelyUp", { v0: formatNumber(TEXT_MAX) })}
        isRequired
        isDisabled={busy}
        rows={3}
        maxLength={TEXT_MAX}
        value={reason}
        onChange={setReason}
        status={submitted && !isReasonValid ? { type: "error", message: t("providers.github.enterAReason") } : undefined}
      />
      <ApprovalLinkField value={link} onChange={setLink} isDisabled={busy} submitted={submitted} />
    </FormDrawer>
  );
}
