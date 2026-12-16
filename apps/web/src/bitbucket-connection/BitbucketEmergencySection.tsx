import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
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
import { Actions, EmptyState, InlineRow, MachineText, PageFailure, Region, RegisterTable, TightStack } from "../ui/layout";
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

const daysRuleText = () => connectorText("providers.common.aWholeNumberOfDaysFrom0To", { v0: MAX_WHOLE_NUMBER });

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
      return connectorText("providers.common.notSetYet");
    case "none":
      return connectorText("providers.common.none");
    case "operator":
    case "default":
      return valueText(setting.current.value);
  }
}

function EmergencyOrigin({ setting }: { setting: TestSetting }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { current, setBy, setAt } = setting;
  if (current.state === "unset") {
    return (
      <Text color="secondary">
        {tProvider("providers.bitbucket.noDefaultSetAValueSoEmergencyPull")}
      </Text>
    );
  }
  if ((current.state === "operator" || current.state === "none") && setBy) {
    return (
      <InlineRow>
        <Text type="supporting" color="secondary">{tProvider("providers.bitbucket.setByOperator")}</Text>
        <Person person={setBy} inline size="supporting" secondary={setAt ? <DateText value={setAt} /> : undefined} />
      </InlineRow>
    );
  }
  if (current.state === "default") {
    return (
      <Text type="supporting" color="secondary">
        {tProvider("providers.bitbucket.default")}{current.source}, {current.version})
      </Text>
    );
  }
  return <Text type="supporting" color="secondary">{tProvider("providers.bitbucket.setByOperator2")}</Text>;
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
      disabledReason = tProvider("providers.bitbucket.enterAnEmergencyTitleMarker");
    } else {
      nextValue = { kind: "label", label: trimmed };
    }
  } else if (setting.kind === "days") {
    const days = parseWholeNumber(daysText);
    if (days === null) {
      disabledReason = daysRuleText();
    } else {
      nextValue = { kind: "days", days };
    }
  }

  return (
    <FormDialog
      isOpen
      onClose={onClose}
      title={tProvider("providers.common.change", { v0: setting.label.toLowerCase() })}
      subtitle={setting.description}
      onSubmit={() => { if (nextValue && !busy) onSave(nextValue); }}
      submitLabel={tProvider("providers.common.saveSetting")}
      isSubmitting={busy}
      isSubmitDisabled={nextValue === null}
      disabledReason={disabledReason}
      error={error || undefined}
    >
      {setting.kind === "label" && (
        <TextInput
          label={setting.label}
          type="text"
          description={setting.nameHint || tProvider("providers.bitbucket.pullRequestTitleMarkerThatIdentifiesAnEmergency")}
          value={labelText}
          onChange={setLabelText}
          isDisabled={busy}
        />
      )}
      {setting.kind === "days" && (
        <TextInput
          label={tProvider("providers.common.days")}
          type="text"
          inputMode="numeric"
          description={daysRuleText()}
          value={daysText}
          onChange={setDaysText}
          isDisabled={busy}
        />
      )}
      <Text color="secondary">
        {tProvider("providers.bitbucket.theNextCollectionRunJudgesWithTheNew")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
        title={tProvider("providers.common.emergencyChangeSettings2")}
        description={tProvider("providers.bitbucket.emergencyPullRequestTitleMarkerAndRetrospectiveApproval")}
      >
        <RegionSkeleton label={tProvider("providers.common.loadingEmergencyChangeSettings")} rows={2} />
      </Region>
    );
  }

  if (state.kind === "error") {
    return (
      <Region
        title={tProvider("providers.common.emergencyChangeSettings2")}
        description={tProvider("providers.bitbucket.emergencyPullRequestTitleMarkerAndRetrospectiveApproval")}
      >
        <PageFailure
          kind="load"
          title={tProvider("providers.bitbucket.couldNotLoadEmergencyChangeSettings")}
          description={tProvider("providers.bitbucket.theMergedPullRequestRuleSettingsCouldNot")}
          onRetry={state.retry}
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
        label: tProvider("providers.common.change", { v0: setting.label.toLowerCase() }),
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
        label: tProvider("providers.common.clearSetting"),
        isDisabled: busy,
        onClick: () => void save(setting, { state: "cleared" }, tProvider("providers.common.cleared", { v0: setting.label }), false),
      });
    }
    return (
      <MoreMenu
        label={tProvider("providers.common.actionsFor", { v0: setting.label.toLowerCase() })}
        alignment="end"
        isDisabled={busy}
        items={items}
      />
    );
  };

  const actionsColumn: TableColumn<TestSetting> = {
    key: "actions",
    header: tProvider("providers.common.actions"),
    width: pixel(96),
    align: "end",
    renderCell: (setting) => <Actions align="end">{rowMenu(setting)}</Actions>,
  };

  const narrowColumns: TableColumn<TestSetting>[] = [
    {
      key: "setting",
      header: tProvider("providers.common.setting"),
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
    { key: "setting", header: tProvider("providers.common.setting"), width: proportional(1.5, { minWidth: 0 }), renderCell: aboutCell },
    { key: "value", header: tProvider("providers.common.value"), width: proportional(1.5, { minWidth: 0 }), renderCell: valueCell },
    ...(canEdit ? [actionsColumn] : []),
  ];

  return (
    <Region
      title={tProvider("providers.common.emergencyChangeSettings2")}
      description={
        canEdit
          ? tProvider("providers.bitbucket.emergencyPullRequestTitleMarkerAndRetrospectiveApproval2")
          : tProvider("providers.bitbucket.emergencyPullRequestTitleMarkerAndRetrospectiveApproval3")
      }
    >
      <RegisterTable
        kind="records"
        aria-label={tProvider("providers.common.emergencyChangeSettings2")}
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
            onSave={(value) => void save(activeSetting, { state: "operator", value }, tProvider("providers.common.saved", { v0: activeSetting.label }), true)}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
      : <Text color="secondary">{tProvider("providers.bitbucket.notRecorded")}</Text>
  );

  const narrowColumns: TableColumn<RetrospectiveApprovalRow>[] = [
    {
      key: "pullRequest",
      header: tProvider("providers.common.pullRequest2"),
      width: proportional(1),
      renderCell: (row) => (
        <TightStack>
          {targetCell(row)}
          {approverCell(row)}
          <Text type="supporting" color="secondary">
            {tProvider("providers.bitbucket.approved")} <DateText value={row.approvedAt} withTime />
          </Text>
        </TightStack>
      ),
    },
  ];

  const columns: TableColumn<RetrospectiveApprovalRow>[] = [
    { key: "pullRequest", header: tProvider("providers.common.pullRequest2"), width: proportional(1.8, { minWidth: 0 }), renderCell: targetCell },
    { key: "approver", header: tProvider("providers.common.approver"), width: proportional(1.1, { minWidth: 0 }), renderCell: approverCell },
    {
      key: "approvedAt",
      header: tProvider("providers.bitbucket.approved"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => <DateText value={row.approvedAt} withTime />,
    },
  ];

  return (
    <Region
      title={tProvider("providers.common.retrospectiveApprovals")}
      description={tProvider("providers.bitbucket.independentPostMergeApprovalsRecordedForEmergencyPull")}
      actions={canRecord && connected && repositories.length > 0 ? (
        <Button label={tProvider("providers.common.recordApproval")} variant="secondary" onClick={onOpenRecord} />
      ) : undefined}
    >
      {rows.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={
            connected
              ? tProvider("providers.bitbucket.recordAnIndependentRetrospectiveApprovalAfterAnEmergency")
              : tProvider("providers.bitbucket.connectABitbucketCloudWorkspaceToRecordRetrospective")
          }
        >
          {tProvider("providers.bitbucket.noRetrospectiveApprovalsRecorded")}
        </EmptyState>
      ) : (
        <RegisterTable
          kind="log"
          aria-label={tProvider("providers.common.retrospectiveApprovals")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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

  const repoError = !repositoryUuid ? tProvider("providers.common.chooseARepository") : undefined;
  const prError = parsedPr === null || !Number.isSafeInteger(parsedPr)
    ? tProvider("providers.common.enterAPositivePullRequestNumber")
    : undefined;
  const approverError = trimmedApprover.length === 0
    ? tProvider("providers.bitbucket.enterTheApproverSBitbucketBracedUserUUID")
    : !isValidBracedUuid(trimmedApprover)
      ? tProvider("providers.bitbucket.useABitbucketBracedUUIDXxxxxxxxXxxxXxxx")
      : undefined;
  const reasonError = reasonChars === 0
    ? tProvider("providers.bitbucket.enterTheReasonForTheRetrospectiveApproval")
    : reasonChars > SHORT_REASON_MAX
      ? tProvider("providers.common.useUpToCharacters", { v0: formatNumber(SHORT_REASON_MAX) })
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
      title={tProvider("providers.common.recordRetrospectiveApproval")}
      subtitle={tProvider("providers.bitbucket.recordsOrReplacesAnIndependentRetrospectiveApprovalApproval")}
      size="wide"
      submitLabel={tProvider("providers.common.recordApproval")}
      isSubmitting={busy}
      isDirty={dirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Selector
        label={tProvider("providers.common.repository")}
        value={repositoryUuid || undefined}
        isDisabled={busy}
        options={repositories.map((repo) => ({
          value: repo.repositoryUuid,
          label: repo.fullName,
          description: repo.productionBranch ? tProvider("providers.bitbucket.productionBranch2", { v0: repo.productionBranch }) : undefined,
        }))}
        onChange={setRepositoryUuid}
        status={submitted && repoError ? { type: "error", message: repoError } : undefined}
      />
      <TextInput
        label={tProvider("providers.common.pullRequestNumber")}
        type="text"
        inputMode="numeric"
        description={tProvider("providers.bitbucket.numericPullRequestIDInBitbucketCloud")}
        value={prNumberText}
        onChange={setPrNumberText}
        isDisabled={busy}
        status={submitted && prError ? { type: "error", message: prError } : undefined}
      />
      <TextInput
        label={tProvider("providers.bitbucket.bitbucketUserUUID")}
        type="text"
        description={tProvider("providers.bitbucket.bracedBitbucketUserUUIDXxxxxxxxXxxxXxxxXxxx")}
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
        label={tProvider("providers.common.reason")}
        description={tProvider("providers.common.whyThisEmergencyChangeWasApprovedRetrospectivelyUp", { v0: formatNumber(SHORT_REASON_MAX) })}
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
