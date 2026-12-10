import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { sessionScopeKey } from "../shared/access";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { InlineRow, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import { StatusMark } from "../ui/status/StatusMark";
import { truncateMiddle } from "../ui/truncate";
import {
  isValidEntraObjectId,
  type EntraRosterDifference,
  type EntraRosterEntry,
  type EntraRosterRequest,
} from "./rosterTransport";
import type { EntraConnection, EntraEvidence } from "./transport";
import { useEntraRoster } from "./useEntraRoster";

const NAME_NOT_READ_LABEL = "Name not read";
const CARRIED_OVER_FALLBACK = "Carried over from the server setting";

type AccountIdentityInfo = {
  objectId: string;
  displayName: string | null;
  userPrincipalName: string | null;
};

type DifferenceRow = {
  id: string;
  userId: string;
  kind: EntraRosterDifference["kind"];
  displayName: string | null;
  userPrincipalName: string | null;
};

type RosterRow = EntraRosterEntry & {
  resolvedDisplayName: string | null;
  resolvedUpn: string | null;
};

function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}

function accountLabel(identity: AccountIdentityInfo): string {
  return identity.displayName?.trim() || identity.userPrincipalName?.trim() || truncateMiddle(identity.objectId);
}

function rosterSummaryMeta(roster: readonly EntraRosterEntry[]): string {
  if (roster.length === 0) return "No accounts yet";
  const expected = roster.filter((entry) => entry.decision === "expected").length;
  const excluded = roster.filter((entry) => entry.decision === "excluded").length;
  return [
    expected > 0 ? `${expected} checked` : null,
    excluded > 0 ? `${excluded} excluded` : null,
  ].filter(Boolean).join(" · ");
}

/**
 * Resolves display name and UPN from the latest run's holders/accounts and the stored roster so
 * both the Differences queue and Confirmed roster name people instead of bare GUIDs.
 */
function buildIdentityIndex(
  evidence: EntraEvidence | null | undefined,
  roster: readonly EntraRosterEntry[],
): Map<string, { displayName: string | null; userPrincipalName: string | null }> {
  const index = new Map<string, { displayName: string | null; userPrincipalName: string | null }>();
  const merge = (objectId: string, displayName: string | null, userPrincipalName: string | null) => {
    const existing = index.get(objectId);
    index.set(objectId, {
      displayName: existing?.displayName?.trim() ? existing.displayName : displayName,
      userPrincipalName: existing?.userPrincipalName?.trim() ? existing.userPrincipalName : userPrincipalName,
    });
  };
  for (const holder of evidence?.otherHolders ?? []) {
    merge(holder.objectId, holder.displayName, holder.userPrincipalName);
  }
  for (const account of evidence?.accounts ?? []) {
    merge(account.objectId, account.displayName, account.userPrincipalName);
  }
  for (const entry of roster) {
    merge(entry.objectId, entry.displayName, entry.userPrincipalName);
  }
  return index;
}

function AccountIdentity({ objectId, displayName, userPrincipalName }: AccountIdentityInfo) {
  const trimmedDisplay = displayName?.trim() || "";
  const trimmedUpn = userPrincipalName?.trim() || "";
  const name = trimmedDisplay || trimmedUpn;
  return (
    <TightStack>
      {name ? (
        <Person
          person={{ id: "", displayName: name }}
          secondary={trimmedDisplay && trimmedUpn ? <bdi>{trimmedUpn}</bdi> : undefined}
        />
      ) : (
        <Text color="secondary">{NAME_NOT_READ_LABEL}</Text>
      )}
      <Text type="supporting" color="secondary">ID {truncateMiddle(objectId)}</Text>
    </TightStack>
  );
}

/** Pending decision note when an operator already decided a difference after the latest run. */
function pendingDifferenceNote(
  difference: EntraRosterDifference,
  entry: EntraRosterEntry | undefined,
  today: string,
): ReactNode {
  if (difference.kind === "unexpected") {
    if (entry?.decision === "expected") return "In the roster · applies next run";
    if (entry?.decision === "excluded" && entry.expiresOn !== null && entry.expiresOn >= today) {
      return <>Excluded until <DateText value={entry.expiresOn} /> · applies next run</>;
    }
    return null;
  }
  if (!entry) return "Removed · applies next run";
  if (entry.decision === "excluded" && entry.expiresOn !== null && entry.expiresOn >= today) {
    return <>Excluded until <DateText value={entry.expiresOn} /> · applies next run</>;
  }
  return null;
}

function DifferencesRegion({
  differences,
  rosterById,
  today,
  busy,
  onQuickDecide,
  onExclude,
}: {
  differences: readonly DifferenceRow[];
  rosterById: ReadonlyMap<string, EntraRosterEntry>;
  today: string;
  busy: boolean;
  onQuickDecide: (objectId: string, request: EntraRosterRequest, successMessage: string) => void;
  onExclude: (target: AccountIdentityInfo) => void;
}) {
  const menuItemsFor = (row: DifferenceRow): MoreMenuProps["items"] => {
    const entry = rosterById.get(row.userId);
    const target: AccountIdentityInfo = {
      objectId: row.userId,
      displayName: row.displayName,
      userPrincipalName: row.userPrincipalName,
    };
    if (row.kind === "unexpected") {
      return [
        ...(entry?.decision !== "expected"
          ? [{
            label: "Add to roster",
            onClick: () => onQuickDecide(row.userId, { change: "expected" }, "Added to the roster"),
          }]
          : []),
        {
          label: entry?.decision === "excluded" ? "Change exclusion" : "Exclude",
          onClick: () => onExclude(target),
        },
        ...(entry?.decision === "expected"
          ? [
            { type: "divider" as const },
            {
              label: "Remove from roster",
              variant: "destructive" as const,
              onClick: () => onQuickDecide(row.userId, { change: "removed" }, "Removed from the roster"),
            },
          ]
          : []),
        ...(entry?.decision === "excluded"
          ? [
            { type: "divider" as const },
            {
              label: "End exclusion",
              variant: "destructive" as const,
              onClick: () => onQuickDecide(row.userId, { change: "removed" }, "Exclusion ended"),
            },
          ]
          : []),
      ];
    }
    if (!entry) {
      return [{
        label: "Add to roster",
        onClick: () => onQuickDecide(row.userId, { change: "expected" }, "Added to the roster"),
      }];
    }
    if (entry.decision === "excluded") {
      return [{
        label: "End exclusion",
        variant: "destructive" as const,
        onClick: () => onQuickDecide(row.userId, { change: "removed" }, "Exclusion ended"),
      }];
    }
    return [{
      label: "Remove from roster",
      variant: "destructive" as const,
      onClick: () => onQuickDecide(row.userId, { change: "removed" }, "Removed from the roster"),
    }];
  };

  const accountCell = (row: DifferenceRow) => (
    <AccountIdentity
      objectId={row.userId}
      displayName={row.displayName}
      userPrincipalName={row.userPrincipalName}
    />
  );

  const differenceCell = (row: DifferenceRow) => {
    const pending = pendingDifferenceNote(row, rosterById.get(row.userId), today);
    return (
      <TightStack>
        <StatusMark
          form="attention"
          label={row.kind === "unexpected" ? "Outside roster" : "Holds no role"}
        />
        {pending && <Text type="supporting" color="secondary">{pending}</Text>}
      </TightStack>
    );
  };

  const menuCell = (row: DifferenceRow) => (
    <MoreMenu
      label={`Roster actions for ${accountLabel({
        objectId: row.userId,
        displayName: row.displayName,
        userPrincipalName: row.userPrincipalName,
      })}`}
      alignment="end"
      isDisabled={busy}
      items={menuItemsFor(row)}
    />
  );

  const narrowColumns: TableColumn<DifferenceRow>[] = [{
    key: "difference",
    header: "Difference",
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <InlineRow justify="between" vAlign="start">
          {accountCell(row)}
          {menuCell(row)}
        </InlineRow>
        {differenceCell(row)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<DifferenceRow>[] = [
    { key: "account", header: "Account", width: proportional(1.6, { minWidth: 0 }), renderCell: accountCell },
    { key: "difference", header: "Difference", width: proportional(1.2, { minWidth: 0 }), renderCell: differenceCell },
    { key: "actions", header: "Actions", width: pixel(96), align: "end", renderCell: menuCell },
  ];

  return (
    <Region level={3} title="Differences" meta={`${differences.length} open`}>
      <RegisterTable
        kind="log"
        aria-label="Roster differences"
        data={differences}
        idKey="id"
        verticalAlign="top"
        columns={columns}
        narrowColumns={narrowColumns}
      />
    </Region>
  );
}

function RosterTable({
  rows,
  today,
  busy,
  onQuickDecide,
  onExclude,
}: {
  rows: readonly RosterRow[];
  today: string;
  busy: boolean;
  onQuickDecide: (objectId: string, request: EntraRosterRequest, successMessage: string) => void;
  onExclude: (target: AccountIdentityInfo) => void;
}) {
  const targetFor = (row: RosterRow): AccountIdentityInfo => ({
    objectId: row.objectId,
    displayName: row.resolvedDisplayName,
    userPrincipalName: row.resolvedUpn,
  });

  const menuItemsFor = (row: RosterRow): MoreMenuProps["items"] => {
    const target = targetFor(row);
    if (row.decision === "expected") {
      return [
        { label: "Exclude", onClick: () => onExclude(target) },
        { type: "divider" as const },
        {
          label: "Remove from roster",
          variant: "destructive" as const,
          onClick: () => onQuickDecide(row.objectId, { change: "removed" }, "Removed from the roster"),
        },
      ];
    }
    return [
      {
        label: "Add to roster",
        onClick: () => onQuickDecide(row.objectId, { change: "expected" }, "Added to the roster"),
      },
      { label: "Change exclusion", onClick: () => onExclude(target) },
      { type: "divider" as const },
      {
        label: "End exclusion",
        variant: "destructive" as const,
        onClick: () => onQuickDecide(row.objectId, { change: "removed" }, "Exclusion ended"),
      },
    ];
  };

  const accountCell = (row: RosterRow) => (
    <AccountIdentity
      objectId={row.objectId}
      displayName={row.resolvedDisplayName}
      userPrincipalName={row.resolvedUpn}
    />
  );

  const statusCell = (row: RosterRow) => {
    if (row.decision === "expected") {
      return <StatusMark form="on" label="Checked" />;
    }
    const expired = row.expiresOn !== null && row.expiresOn < today;
    if (expired) {
      return (
        <StatusMark
          form="attention"
          label="Exclusion expired"
          detail={row.expiresOn ? <>Ended <DateText value={row.expiresOn} /></> : undefined}
        />
      );
    }
    return (
      <StatusMark
        form="plain"
        label="Excluded"
        detail={row.expiresOn ? <>Until <DateText value={row.expiresOn} /></> : undefined}
      />
    );
  };

  const decisionCell = (row: RosterRow) => (
    <TightStack>
      {row.decidedBy ? (
        <>
          <Person person={row.decidedBy} secondary={<DateText value={row.decidedAt} withTime />} />
          {row.reason && <Text type="supporting" color="secondary"><bdi>{row.reason}</bdi></Text>}
        </>
      ) : (
        <>
          <Text type="supporting" color="secondary">{row.reason ?? CARRIED_OVER_FALLBACK}</Text>
          <Text type="supporting" color="secondary"><DateText value={row.decidedAt} withTime /></Text>
        </>
      )}
    </TightStack>
  );

  const menuCell = (row: RosterRow) => (
    <MoreMenu
      label={`Roster actions for ${accountLabel(targetFor(row))}`}
      alignment="end"
      isDisabled={busy}
      items={menuItemsFor(row)}
    />
  );

  const narrowColumns: TableColumn<RosterRow>[] = [{
    key: "objectId",
    header: "Account",
    width: proportional(1),
    renderCell: (row) => (
      <TightStack>
        <InlineRow justify="between" vAlign="start">
          {accountCell(row)}
          {menuCell(row)}
        </InlineRow>
        {statusCell(row)}
        {decisionCell(row)}
      </TightStack>
    ),
  }];

  const columns: TableColumn<RosterRow>[] = [
    { key: "account", header: "Account", width: proportional(1.5, { minWidth: 0 }), renderCell: accountCell },
    { key: "status", header: "Status", width: proportional(1.2, { minWidth: 0 }), renderCell: statusCell },
    { key: "decision", header: "Decision", width: proportional(1.6, { minWidth: 0 }), renderCell: decisionCell },
    { key: "actions", header: "Actions", width: pixel(96), align: "end", renderCell: menuCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label="Administrator roster"
      data={rows}
      idKey="objectId"
      verticalAlign="top"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AddAccountDrawer({
  isOpen,
  busy,
  error,
  onSave,
  onClose,
}: {
  isOpen: boolean;
  busy: boolean;
  error: string;
  onSave: (objectId: string, reason: string | null) => void;
  onClose: () => void;
}) {
  const [objectId, setObjectId] = useState("");
  const [reason, setReason] = useState("");
  const [idTouched, setIdTouched] = useState(false);

  const trimmedId = objectId.trim();
  const trimmedReason = reason.trim();
  const idInvalid = trimmedId.length > 0 && !isValidEntraObjectId(trimmedId);
  const disabledReason = !trimmedId
    ? "Enter a Microsoft Entra ID object ID."
    : idInvalid
      ? "Enter a valid GUID object ID."
      : undefined;

  return (
    <FormDrawer
      size="wide"
      isOpen={isOpen}
      title="Add administrator to roster"
      subtitle="Evaluated on the next Microsoft Entra ID run."
      submitLabel="Add to roster"
      isSubmitting={busy}
      isDirty={trimmedId.length > 0 || trimmedReason.length > 0}
      error={error || undefined}
      disabledReason={disabledReason}
      onSubmit={() => onSave(trimmedId.toLowerCase(), trimmedReason || null)}
      onClose={onClose}
    >
      <TextInput
        label="Object ID"
        description="Microsoft Entra ID object ID (GUID)."
        value={objectId}
        onChange={setObjectId}
        onBlur={() => setIdTouched(true)}
        status={idTouched && idInvalid ? { type: "error", message: "Enter a valid GUID object ID." } : undefined}
        isDisabled={busy}
        hasAutoFocus
      />
      <TextArea
        label="Reason"
        isOptional
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}

function ExcludeDrawer({
  target,
  current,
  busy,
  error,
  onSave,
  onClose,
}: {
  target: AccountIdentityInfo | null;
  current: EntraRosterEntry | undefined;
  busy: boolean;
  error: string;
  onSave: (reason: string, expiresOn: string) => void;
  onClose: () => void;
}) {
  const editing = current?.decision === "excluded";
  const initialReason = editing ? (current.reason ?? "") : "";
  const initialExpiry = editing ? (current.expiresOn ?? "") : "";
  const [reason, setReason] = useState(initialReason);
  const [expiresOn, setExpiresOn] = useState<DateInputProps["value"]>(
    (initialExpiry || undefined) as DateInputProps["value"],
  );

  const today = todayUtc();
  const expiry = typeof expiresOn === "string" && isControlDate(expiresOn) ? expiresOn : "";
  const disabledReason = !reason.trim()
    ? "Give a reason for the exclusion."
    : !expiry
      ? "Choose the last day the exclusion covers."
      : expiry < today
        ? "The exclusion must cover today or a later day."
        : undefined;

  return (
    <FormDrawer
      size="wide"
      isOpen={target !== null}
      title={editing ? "Change exclusion" : "Exclude administrator"}
      subtitle="Listed with your reason until the end of that day, UTC, and not evaluated."
      submitLabel={editing ? "Save exclusion" : "Exclude"}
      isSubmitting={busy}
      isDirty={reason.trim() !== initialReason || expiry !== initialExpiry}
      error={error || undefined}
      disabledReason={disabledReason}
      onSubmit={() => onSave(reason.trim(), expiry)}
      onClose={onClose}
    >
      {target && (
        <AccountIdentity
          objectId={target.objectId}
          displayName={target.displayName}
          userPrincipalName={target.userPrincipalName}
        />
      )}
      <TextArea
        label="Reason"
        value={reason}
        onChange={setReason}
        rows={3}
        maxLength={TEXT_MAX}
        isDisabled={busy}
      />
      <DateField
        label="Excluded until (UTC)"
        value={expiresOn}
        onChange={setExpiresOn}
        isDisabled={busy}
        min={today as DateInputProps["min"]}
      />
    </FormDrawer>
  );
}

/**
 * Unconditional hook owning the Microsoft Entra ID administrator roster region and its wide form
 * drawers (`AddAccountDrawer`, `ExcludeDrawer`), returned separately so `<Page overlays>` mounts
 * drawers outside `.oc-page-regions`.
 */
export function useEntraRosterPanel(
  access: WorkspaceAccess,
  connection: EntraConnection | null,
  rejectScope: (failure: unknown) => boolean,
): { region: ReactNode; overlays: ReactNode } {
  const { busy, decide, clearFailures } = useEntraRoster(access, rejectScope);
  const [addOpen, setAddOpen] = useState(false);
  const [addError, setAddError] = useState("");
  const [excluding, setExcluding] = useState<AccountIdentityInfo | null>(null);
  const [excludeError, setExcludeError] = useState("");
  const scopeId = sessionScopeKey(access).join("\0");

  useEffect(() => {
    setAddOpen(false);
    setAddError("");
    setExcluding(null);
    setExcludeError("");
  }, [scopeId]);

  if (!connection) {
    return { region: null, overlays: null };
  }

  const evidence = connection.result?.evidence;
  const roster = connection.roster;
  const rosterById = new Map(roster.map((entry) => [entry.objectId, entry]));
  const identityIndex = buildIdentityIndex(evidence, roster);
  const today = todayUtc();

  const differenceRows: DifferenceRow[] = (evidence?.differences ?? []).map((difference) => {
    const resolved = identityIndex.get(difference.userId);
    return {
      id: `${difference.userId}:${difference.kind}`,
      userId: difference.userId,
      kind: difference.kind,
      displayName: resolved?.displayName ?? null,
      userPrincipalName: resolved?.userPrincipalName ?? null,
    };
  });

  const rosterRows: RosterRow[] = roster.map((entry) => {
    const resolved = identityIndex.get(entry.objectId);
    return {
      ...entry,
      resolvedDisplayName: entry.displayName?.trim() ? entry.displayName : (resolved?.displayName ?? null),
      resolvedUpn: entry.userPrincipalName?.trim() ? entry.userPrincipalName : (resolved?.userPrincipalName ?? null),
    };
  });

  function openAddDrawer() {
    clearFailures();
    setAddError("");
    setAddOpen(true);
  }

  function openExcludeDrawer(target: AccountIdentityInfo) {
    clearFailures();
    setExcludeError("");
    setExcluding(target);
  }

  function handleQuickDecide(objectId: string, request: EntraRosterRequest, successMessage: string) {
    if (busy) return;
    void decide(objectId, request, { mode: "quick", successMessage });
  }

  async function submitAdd(objectId: string, reason: string | null) {
    if (busy) return;
    setAddError("");
    const result = await decide(
      objectId,
      reason ? { change: "expected", reason } : { change: "expected" },
      { mode: "drawer", successMessage: "Added to the roster" },
    );
    if (result.status === "ok") setAddOpen(false);
    else if (result.status === "error") setAddError(result.message);
  }

  async function submitExclude(reason: string, expiresOn: string) {
    if (busy || !excluding) return;
    setExcludeError("");
    const editing = rosterById.get(excluding.objectId)?.decision === "excluded";
    const result = await decide(
      excluding.objectId,
      { change: "excluded", reason, expiresOn },
      { mode: "drawer", successMessage: editing ? "Exclusion saved" : "Excluded from the check" },
    );
    if (result.status === "ok") setExcluding(null);
    else if (result.status === "error") setExcludeError(result.message);
  }

  const empty = rosterRows.length === 0 && differenceRows.length === 0;
  const excludedEntry = excluding ? rosterById.get(excluding.objectId) : undefined;

  const region = (
    <Region
      level={2}
      title="Administrator roster"
      meta={rosterSummaryMeta(roster)}
      actions={(
        <Button
          label="Add account"
          variant="secondary"
          isDisabled={busy}
          onClick={openAddDrawer}
        />
      )}
    >
      {empty ? (
        <EmptyState
          headingLevel={3}
          isCompact
          title="No accounts in the roster yet"
          description="Run the check to list role holders, or add an account by object ID."
        />
      ) : (
        <>
          {differenceRows.length > 0 && (
            <DifferencesRegion
              differences={differenceRows}
              rosterById={rosterById}
              today={today}
              busy={busy}
              onQuickDecide={handleQuickDecide}
              onExclude={openExcludeDrawer}
            />
          )}
          {rosterRows.length > 0 && (
            differenceRows.length > 0 ? (
              <Region level={3} title="Confirmed roster">
                <RosterTable
                  rows={rosterRows}
                  today={today}
                  busy={busy}
                  onQuickDecide={handleQuickDecide}
                  onExclude={openExcludeDrawer}
                />
              </Region>
            ) : (
              <RosterTable
                rows={rosterRows}
                today={today}
                busy={busy}
                onQuickDecide={handleQuickDecide}
                onExclude={openExcludeDrawer}
              />
            )
          )}
        </>
      )}
    </Region>
  );

  const overlays = (
    <>
      <AddAccountDrawer
        key={addOpen ? "add-open" : "add-closed"}
        isOpen={addOpen}
        busy={busy}
        error={addOpen ? addError : ""}
        onSave={(objectId, reason) => void submitAdd(objectId, reason)}
        onClose={() => {
          setAddOpen(false);
          setAddError("");
        }}
      />
      <ExcludeDrawer
        key={excluding?.objectId ?? "exclude-closed"}
        target={excluding}
        current={excludedEntry}
        busy={busy}
        error={excluding ? excludeError : ""}
        onSave={(reason, expiresOn) => void submitExclude(reason, expiresOn)}
        onClose={() => {
          setExcluding(null);
          setExcludeError("");
        }}
      />
    </>
  );

  return { region, overlays };
}
