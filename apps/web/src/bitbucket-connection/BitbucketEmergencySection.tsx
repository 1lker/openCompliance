import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { codePointLength } from "../shared/decoders";
import { SHORT_REASON_MAX } from "../shared/limits";
import { MAX_WHOLE_NUMBER, valueText, type ParameterValue, type SettingChange, type TestSetting } from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, InlineRow, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { truncateMiddle } from "../ui/truncate";
import {
  isValidBracedUuid,
  type BitbucketRepositoryView,
  type BitbucketRetrospectiveApprovalRecord,
  type BitbucketRetrospectiveApprovalRequest,
} from "./transport";
import type { EmergencySettingsState } from "./useBitbucketConnection";

const DAYS_RULE = `A whole number of days from 0 to ${MAX_WHOLE_NUMBER}.`;

function parseWholeNumber(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return parsed <= MAX_WHOLE_NUMBER ? parsed : null;
}

/**
 * Displays an emergency-change setting's value. Unset settings explicitly show "Not set yet" and
 * never fabricate a default value.
 */
function emergencyValueText(setting: TestSetting): string {
  switch (setting.current.state) {
    case "unset":
      return "Not set yet";
    case "none":
      return "None";
    case "operator":
    case "default":
      return valueText(setting.current.value);
  }
}

function EmergencyOrigin({ setting }: { setting: TestSetting }) {
  const { current, setBy, setAt } = setting;
  if (current.state === "unset") {
    return (
      <Text color="secondary">
        No default: set a value so emergency pull requests can be judged.
      </Text>
    );
  }
  if ((current.state === "operator" || current.state === "none") && setBy) {
    return (
      <InlineRow>
        <Text type="supporting" color="secondary">Set by operator ·</Text>
        <Person person={setBy} inline size="supporting" secondary={setAt ? <DateText value={setAt} /> : undefined} />
      </InlineRow>
    );
  }
  if (current.state === "default") {
    return (
      <Text type="supporting" color="secondary">
        Default ({current.source}, {current.version})
      </Text>
    );
  }
  return <Text type="supporting" color="secondary">Set by operator</Text>;
}

function EmergencySettingDialog({
  setting,
  busy,
  error,
  onSave,
  onClose,
}: {
  setting: TestSetting;
  busy: boolean;
  error: string;
  onSave: (value: ParameterValue) => void;
  onClose: () => void;
}) {
  const existingValue = setting.current.state === "operator" || setting.current.state === "default"
    ? setting.current.value
    : null;
  const [labelText, setLabelText] = useState(
    existingValue?.kind === "label" ? existingValue.label : "",
  );
  const [daysText, setDaysText] = useState(
    existingValue?.kind === "days" ? String(existingValue.days) : "",
  );

  let nextValue: ParameterValue | null = null;
  let disabledReason: string | undefined;

  if (setting.kind === "label") {
    const trimmed = labelText.trim();
    if (trimmed.length === 0) {
      disabledReason = "Enter an emergency title marker.";
    } else {
      nextValue = { kind: "label", label: trimmed };
    }
  } else if (setting.kind === "days") {
    const days = parseWholeNumber(daysText);
    if (days === null) {
      disabledReason = DAYS_RULE;
    } else {
      nextValue = { kind: "days", days };
    }
  }

  return (
    <FormDialog
      isOpen
      onClose={onClose}
      title={`Change ${setting.label.toLowerCase()}`}
      subtitle={setting.description}
      onSubmit={() => { if (nextValue && !busy) onSave(nextValue); }}
      submitLabel="Save setting"
      isSubmitting={busy}
      isSubmitDisabled={nextValue === null}
      disabledReason={disabledReason}
      error={error || undefined}
    >
      {setting.kind === "label" && (
        <TextInput
          label={setting.label}
          type="text"
          description={setting.nameHint || "Pull request title marker that identifies an emergency change."}
          value={labelText}
          onChange={setLabelText}
          isDisabled={busy}
        />
      )}
      {setting.kind === "days" && (
        <TextInput
          label="Days"
          type="text"
          inputMode="numeric"
          description={DAYS_RULE}
          value={daysText}
          onChange={setDaysText}
          isDisabled={busy}
        />
      )}
      <Text color="secondary">
        The next collection run judges with the new value; earlier results keep theirs.
      </Text>
    </FormDialog>
  );
}

/**
 * Displays and (when the member holds `test_settings:workspace`) edits Bitbucket Cloud's two
 * emergency-change settings on `bitbucket-merged-pr-approved`:
 * `emergency_title_marker` and `retrospective_approval_window_days`.
 */
export function BitbucketEmergencySettingsSection({
  state,
  busy,
  onChangeSetting,
}: {
  state: EmergencySettingsState;
  busy: boolean;
  onChangeSetting: (
    setting: TestSetting,
    change: SettingChange,
    doneMessage: string,
    fromDialog: boolean,
  ) => Promise<string | null>;
}) {
  const toast = useActionToast();
  const [editing, setEditing] = useState<TestSetting | null>(null);
  const [dialogError, setDialogError] = useState("");

  if (state.kind === "hidden") return null;

  async function save(
    setting: TestSetting,
    change: SettingChange,
    doneMessage: string,
    fromDialog: boolean,
  ) {
    setDialogError("");
    const failure = await onChangeSetting(setting, change, doneMessage, fromDialog);
    if (failure) {
      setDialogError(failure);
    } else if (fromDialog) {
      setEditing(null);
    }
  }

  if (state.kind === "loading") {
    return (
      <Region
        title="Emergency-change settings"
        description="Emergency pull request title marker and retrospective approval window for merged pull request checks."
      >
        <RegionSkeleton label="Loading emergency-change settings" rows={2} />
      </Region>
    );
  }

  if (state.kind === "error") {
    return (
      <Region
        title="Emergency-change settings"
        description="Emergency pull request title marker and retrospective approval window for merged pull request checks."
      >
        <Banner
          status="error"
          role="alert"
          title="Could not load emergency-change settings"
          description="The merged pull request rule settings could not be read. Try again."
          endContent={<Button label="Retry" onClick={state.retry} />}
        />
      </Region>
    );
  }

  const { settings, canEdit } = state;

  const aboutCell = (setting: TestSetting) => (
    <TightStack>
      <Text weight="semibold">{setting.label}</Text>
      <Text color="secondary">{setting.description}</Text>
    </TightStack>
  );

  const valueCell = (setting: TestSetting) => (
    <TightStack>
      <Text>{emergencyValueText(setting)}</Text>
      <EmergencyOrigin setting={setting} />
    </TightStack>
  );

  const rowMenu = (setting: TestSetting) => {
    const items: DropdownMenuOption[] = [
      {
        label: `Change ${setting.label.toLowerCase()}`,
        isDisabled: busy,
        onClick: () => {
          toast.clearFailures();
          setDialogError("");
          setEditing(setting);
        },
      },
    ];
    if (setting.current.state === "operator" || setting.current.state === "none") {
      items.push({
        label: "Clear setting",
        isDisabled: busy,
        onClick: () => void save(setting, { state: "cleared" }, `${setting.label} cleared`, false),
      });
    }
    return (
      <MoreMenu
        label={`Actions for ${setting.label.toLowerCase()}`}
        alignment="end"
        isDisabled={busy}
        items={items}
      />
    );
  };

  const actionsColumn: TableColumn<TestSetting> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    align: "end",
    renderCell: (setting) => <Actions align="end">{rowMenu(setting)}</Actions>,
  };

  const narrowColumns: TableColumn<TestSetting>[] = [
    {
      key: "setting",
      header: "Setting",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (setting) => (
        <TightStack>
          {aboutCell(setting)}
          {valueCell(setting)}
        </TightStack>
      ),
    },
    ...(canEdit ? [actionsColumn] : []),
  ];

  const columns: TableColumn<TestSetting>[] = [
    { key: "setting", header: "Setting", width: proportional(1.5, { minWidth: 0 }), renderCell: aboutCell },
    { key: "value", header: "Value", width: proportional(1.5, { minWidth: 0 }), renderCell: valueCell },
    ...(canEdit ? [actionsColumn] : []),
  ];

  return (
    <Region
      title="Emergency-change settings"
      description={
        canEdit
          ? "Emergency pull request title marker and retrospective approval window. Unset values have no default and apply from the next run once set."
          : "Emergency pull request title marker and retrospective approval window. Only a member with test settings access can change them."
      }
    >
      <RegisterTable
        kind="records"
        aria-label="Emergency-change settings"
        data={settings}
        idKey="key"
        verticalAlign="top"
        columns={columns}
        narrowColumns={narrowColumns}
      />
      <OverlayPresence value={editing}>
        {(activeSetting) => (
          <EmergencySettingDialog
            key={activeSetting.key}
            setting={activeSetting}
            busy={busy}
            error={dialogError}
            onSave={(value) => void save(activeSetting, { state: "operator", value }, `${activeSetting.label} saved`, true)}
            onClose={() => setEditing(null)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}

type RetrospectiveApprovalRow = BitbucketRetrospectiveApprovalRecord & { rowId: string };

/**
 * Lists server-stamped retrospective approvals recorded for emergency Bitbucket Cloud pull requests.
 */
export function BitbucketRetrospectiveApprovalsSection({
  approvals,
  repositories,
  canRecord,
  connected,
  onOpenRecord,
}: {
  approvals: readonly BitbucketRetrospectiveApprovalRecord[];
  repositories: readonly BitbucketRepositoryView[];
  canRecord: boolean;
  connected: boolean;
  onOpenRecord: () => void;
}) {
  const repoNames = new Map(repositories.map((repo) => [repo.repositoryUuid, repo.fullName]));
  const rows: RetrospectiveApprovalRow[] = approvals.map((record) => ({
    ...record,
    rowId: `${record.repositoryUuid}#${record.pullRequestId}`,
  }));

  const targetCell = (row: RetrospectiveApprovalRow) => {
    const repoName = repoNames.get(row.repositoryUuid);
    return (
      <TightStack>
        <MachineText>{`${repoName ?? truncateMiddle(row.repositoryUuid)} #${row.pullRequestId}`}</MachineText>
        <Text color="secondary">{row.reason}</Text>
      </TightStack>
    );
  };

  const approverCell = (row: RetrospectiveApprovalRow) => (
    row.approverBitbucketUuid
      ? <MachineText>{truncateMiddle(row.approverBitbucketUuid)}</MachineText>
      : <Text color="secondary">Not recorded</Text>
  );

  const narrowColumns: TableColumn<RetrospectiveApprovalRow>[] = [
    {
      key: "pullRequest",
      header: "Pull request",
      width: proportional(1),
      renderCell: (row) => (
        <TightStack>
          {targetCell(row)}
          {approverCell(row)}
          <Text type="supporting" color="secondary">
            Approved <DateText value={row.approvedAt} withTime />
          </Text>
        </TightStack>
      ),
    },
  ];

  const columns: TableColumn<RetrospectiveApprovalRow>[] = [
    { key: "pullRequest", header: "Pull request", width: proportional(1.8, { minWidth: 0 }), renderCell: targetCell },
    { key: "approver", header: "Approver", width: proportional(1.1, { minWidth: 0 }), renderCell: approverCell },
    {
      key: "approvedAt",
      header: "Approved",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => <DateText value={row.approvedAt} withTime />,
    },
  ];

  return (
    <Region
      title="Retrospective approvals"
      description="Independent post-merge approvals recorded for emergency pull requests. Approval timestamps are stamped by the server."
      actions={canRecord && connected && repositories.length > 0 ? (
        <Button label="Record approval" variant="secondary" onClick={onOpenRecord} />
      ) : undefined}
    >
      {rows.length === 0 ? (
        <EmptyState
          headingLevel={3}
          isCompact
          title="No retrospective approvals recorded"
          description={
            connected
              ? "Record an independent retrospective approval after an emergency pull request is merged into a production branch."
              : "Connect a Bitbucket Cloud workspace to record retrospective approvals."
          }
        />
      ) : (
        <RegisterTable
          kind="log"
          aria-label="Retrospective approvals"
          data={rows}
          idKey="rowId"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
    </Region>
  );
}

/**
 * Form drawer to record or replace a server-stamped retrospective approval for an emergency pull request.
 */
export function RetrospectiveApprovalDrawer({
  repositories,
  initialRepositoryUuid,
  busy,
  error,
  approverServerError,
  onSave,
  onClose,
}: {
  repositories: readonly BitbucketRepositoryView[];
  initialRepositoryUuid?: string;
  busy: boolean;
  error: string;
  approverServerError?: string;
  onSave: (input: BitbucketRetrospectiveApprovalRequest) => void;
  onClose: () => void;
}) {
  const defaultRepoUuid = initialRepositoryUuid ?? repositories[0]?.repositoryUuid ?? "";
  const [repositoryUuid, setRepositoryUuid] = useState(defaultRepoUuid);
  const [prNumberText, setPrNumberText] = useState("");
  const [approverUuid, setApproverUuid] = useState("");
  const [reason, setReason] = useState("");
  const [submitted, setSubmitted] = useState(false);

  const trimmedPr = prNumberText.trim();
  const parsedPr = /^[1-9][0-9]*$/.test(trimmedPr) ? Number(trimmedPr) : null;
  const trimmedApprover = approverUuid.trim();
  const trimmedReason = reason.trim();
  const reasonChars = codePointLength(trimmedReason);

  const repoError = !repositoryUuid ? "Choose a repository." : undefined;
  const prError = parsedPr === null || !Number.isSafeInteger(parsedPr)
    ? "Enter a positive pull request number."
    : undefined;
  const approverError = trimmedApprover.length === 0
    ? "Enter the approver's Bitbucket braced user UUID."
    : !isValidBracedUuid(trimmedApprover)
      ? "Use a Bitbucket braced UUID ({xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx})."
      : undefined;
  const reasonError = reasonChars === 0
    ? "Enter the reason for the retrospective approval."
    : reasonChars > SHORT_REASON_MAX
      ? `Use up to ${SHORT_REASON_MAX.toLocaleString("en-US")} characters.`
      : undefined;

  const disabledReason = repoError ?? prError ?? approverError ?? reasonError;
  const dirty = repositoryUuid !== defaultRepoUuid
    || trimmedPr.length > 0
    || trimmedApprover.length > 0
    || trimmedReason.length > 0;

  function handleSubmit() {
    setSubmitted(true);
    if (busy || disabledReason || parsedPr === null) return;
    onSave({
      repositoryUuid,
      pullRequestId: parsedPr,
      approverBitbucketUuid: trimmedApprover,
      reason: trimmedReason,
    });
  }

  return (
    <FormDrawer
      isOpen
      title="Record retrospective approval"
      subtitle="Records or replaces an independent retrospective approval. Approval time is stamped on the server."
      size="wide"
      submitLabel="Record approval"
      isSubmitting={busy}
      isDirty={dirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Selector
        label="Repository"
        value={repositoryUuid || undefined}
        isDisabled={busy}
        options={repositories.map((repo) => ({
          value: repo.repositoryUuid,
          label: repo.fullName,
          description: repo.productionBranch ? `Production branch: ${repo.productionBranch}` : undefined,
        }))}
        onChange={setRepositoryUuid}
        status={submitted && repoError ? { type: "error", message: repoError } : undefined}
      />
      <TextInput
        label="Pull request number"
        type="text"
        inputMode="numeric"
        description="Numeric pull request ID in Bitbucket Cloud."
        value={prNumberText}
        onChange={setPrNumberText}
        isDisabled={busy}
        status={submitted && prError ? { type: "error", message: prError } : undefined}
      />
      <TextInput
        label="Bitbucket user UUID"
        type="text"
        description="Braced Bitbucket user UUID ({xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}) of a workspace member other than the PR author."
        value={approverUuid}
        onChange={setApproverUuid}
        isDisabled={busy}
        status={
          approverServerError
            ? { type: "error", message: approverServerError }
            : submitted && approverError
              ? { type: "error", message: approverError }
              : undefined
        }
      />
      <TextArea
        label="Reason"
        description={`Why this emergency change was approved retrospectively (up to ${SHORT_REASON_MAX.toLocaleString("en-US")} characters).`}
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={SHORT_REASON_MAX}
        isDisabled={busy}
        status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
      />
    </FormDrawer>
  );
}
