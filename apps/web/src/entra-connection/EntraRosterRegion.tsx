import { DifferenceGroups } from "../connectors/DifferenceGroups";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { Fragment, useEffect, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { TimedExcludeDrawer, todayUtc } from "../connectors/TimedExcludeDrawer";
import { sessionScopeKey } from "../shared/access";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { EmptyState, InlineRow, Region, RegisterTable, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, personName } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { truncateMiddle } from "../ui/truncate";
import {
  EntraAccountIdentity,
  entraAccountLabel,
  formatEntraRoles,
  type EntraAccountIdentityInfo,
} from "./EntraAccountIdentity";
import type {
  EntraRosterDifference,
  EntraRosterEntry,
  EntraRosterRequest,
} from "./rosterTransport";
import type { EntraConnection, EntraEvidence, EntraRoleHolding } from "./transport";
import { useEntraRoster } from "./useEntraRoster";
import { useMissingInput } from "../ui/forms/useMissingInput";

const carriedOverFallbackText = () => connectorText("providers.entra.carriedOverFromTheServerSetting");

type NonMemberKind = "guest" | "service_principal";

const NON_MEMBER_LABELS: Record<NonMemberKind, string> = {
  get guest() { return connectorText("providers.entra.guestAccount"); },
  get service_principal() { return connectorText("providers.entra.servicePrincipal"); },
};

type AccountTarget = EntraAccountIdentityInfo & {
  roles: readonly EntraRoleHolding[];
};

type ResolvedIdentity = {
  displayName: string | null;
  userPrincipalName: string | null;
  roles: EntraRoleHolding[];
};

type DifferenceRow = {
  id: string;
  userId: string;
  kind: EntraRosterDifference["kind"];
  displayName: string | null;
  userPrincipalName: string | null;
  roles: readonly EntraRoleHolding[];
  nonMemberKind: NonMemberKind | null;
};

type RosterRow = EntraRosterEntry & {
  resolvedDisplayName: string | null;
  resolvedUpn: string | null;
  roles: readonly EntraRoleHolding[];
  nonMemberKind: NonMemberKind | null;
};

type RemovalAction = "remove" | "end_exclusion";
type RemovalTarget = { target: AccountTarget; action: RemovalAction };

function joinSupportingParts(parts: readonly (ReactNode | false | null | undefined)[]): ReactNode {
  const shown = parts.filter((part): part is ReactNode => part !== null && part !== undefined && part !== false && part !== "");
  if (shown.length === 0) return undefined;
  return (
    <>
      {shown.map((part, index) => (
        <Fragment key={index}>{index > 0 && " · "}{part}</Fragment>
      ))}
    </>
  );
}

function buildNonMemberKinds(evidence: EntraEvidence | null | undefined): Map<string, NonMemberKind> {
  const kinds = new Map<string, NonMemberKind>();
  for (const holder of evidence?.otherHolders ?? []) {
    if (holder.kind === "guest" || holder.kind === "service_principal") {
      kinds.set(holder.objectId, holder.kind);
    }
  }
  return kinds;
}

function rosterSummaryMeta(
  roster: readonly EntraRosterEntry[],
  today: string,
  nonMemberIds: ReadonlySet<string>,
): string {
  if (roster.length === 0) return connectorText("providers.entra.noAccountsYet");
  let checked = 0;
  let activeExcluded = 0;
  let expiredExcluded = 0;
  let notEvaluated = 0;
  for (const entry of roster) {
    if (nonMemberIds.has(entry.objectId)) {
      notEvaluated += 1;
    } else if (entry.decision === "expected") {
      checked += 1;
    } else if (entry.expiresOn !== null && entry.expiresOn < today) {
      expiredExcluded += 1;
    } else {
      activeExcluded += 1;
    }
  }
  return [
    checked > 0 ? connectorText("providers.entra.checked2", { v0: checked }) : null,
    activeExcluded > 0 ? connectorText("providers.common.excluded2", { v0: activeExcluded }) : null,
    expiredExcluded > 0
      ? connectorText("providers.entra.expiredExclusions", { count: expiredExcluded, amount: connectorCount(expiredExcluded) })
      : null,
    notEvaluated > 0 ? connectorText("providers.entra.notEvaluated", { v0: notEvaluated }) : null,
  ].filter(Boolean).join(" · ");
}

/**
 * Resolves display name, UPN, and observed directory roles from the latest run's holders/accounts
 * and the stored roster so Differences, Confirmed roster, and drawers name people and roles
 * instead of bare GUIDs.
 */
function buildIdentityIndex(
  evidence: EntraEvidence | null | undefined,
  roster: readonly EntraRosterEntry[],
): Map<string, ResolvedIdentity> {
  const index = new Map<string, ResolvedIdentity>();
  const merge = (
    objectId: string,
    displayName: string | null,
    userPrincipalName: string | null,
    roles: readonly EntraRoleHolding[] = [],
  ) => {
    const existing = index.get(objectId);
    index.set(objectId, {
      displayName: existing?.displayName?.trim() ? existing.displayName : displayName,
      userPrincipalName: existing?.userPrincipalName?.trim() ? existing.userPrincipalName : userPrincipalName,
      roles: existing && existing.roles.length > 0 ? existing.roles : [...roles],
    });
  };
  for (const holder of evidence?.otherHolders ?? []) {
    merge(holder.objectId, holder.displayName, holder.userPrincipalName, holder.roles);
  }
  for (const account of evidence?.accounts ?? []) {
    merge(account.objectId, account.displayName, account.userPrincipalName, account.roles);
  }
  for (const entry of roster) {
    merge(entry.objectId, entry.displayName, entry.userPrincipalName);
  }
  return index;
}

/**
 * Discovered member role holders from the latest run that are eligible to be added to the roster:
 * excludes already-expected entries, accounts holding no roles, and non-member principals (guests
 * and service principals).
 */
function buildAddCandidates(
  evidence: EntraEvidence | null | undefined,
  rosterById: ReadonlyMap<string, EntraRosterEntry>,
  nonMemberKinds: ReadonlyMap<string, NonMemberKind>,
): AccountTarget[] {
  if (!evidence) return [];
  const byId = new Map<string, AccountTarget>();
  const consider = (candidate: AccountTarget) => {
    if (candidate.roles.length === 0) return;
    if (nonMemberKinds.has(candidate.objectId)) return;
    if (rosterById.get(candidate.objectId)?.decision === "expected") return;
    if (!byId.has(candidate.objectId)) byId.set(candidate.objectId, candidate);
  };
  for (const holder of evidence.otherHolders) {
    if (holder.kind === "not_selected" || holder.kind === "excluded") {
      consider({
        objectId: holder.objectId,
        displayName: holder.displayName,
        userPrincipalName: holder.userPrincipalName,
        roles: holder.roles,
      });
    }
  }
  for (const account of evidence.accounts) {
    consider({
      objectId: account.objectId,
      displayName: account.displayName,
      userPrincipalName: account.userPrincipalName,
      roles: account.roles,
    });
  }
  return [...byId.values()].sort((a, b) => {
    const aNamed = Boolean(a.displayName?.trim() || a.userPrincipalName?.trim());
    const bNamed = Boolean(b.displayName?.trim() || b.userPrincipalName?.trim());
    if (aNamed !== bNamed) return aNamed ? -1 : 1;
    const byLabel = entraAccountLabel(a).localeCompare(entraAccountLabel(b), undefined, { sensitivity: "base" });
    if (byLabel !== 0) return byLabel;
    return a.objectId.localeCompare(b.objectId);
  });
}

/** Pending decision note when an operator already decided a difference after the latest run. */
function pendingDifferenceNote(
  difference: DifferenceRow,
  entry: EntraRosterEntry | undefined,
  today: string,
): ReactNode {
  if (difference.nonMemberKind !== null) {
    return !entry ? connectorText("providers.entra.removedAppliesNextRun") : null;
  }
  if (difference.kind === "unexpected") {
    if (entry?.decision === "expected") return connectorText("providers.entra.inTheRosterAppliesNextRun");
    if (entry?.decision === "excluded" && entry.expiresOn !== null && entry.expiresOn >= today) {
      return <>{connectorText("providers.entra.excludedUntil")} <DateText value={entry.expiresOn} /> {connectorText("providers.entra.appliesNextRun")}</>;
    }
    return null;
  }
  if (!entry) return connectorText("providers.entra.removedAppliesNextRun");
  if (entry.decision === "excluded" && entry.expiresOn !== null && entry.expiresOn >= today) {
    return <>{connectorText("providers.entra.excludedUntil")} <DateText value={entry.expiresOn} /> {connectorText("providers.entra.appliesNextRun")}</>;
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
  onRequestRemove,
}: {
  differences: readonly DifferenceRow[];
  rosterById: ReadonlyMap<string, EntraRosterEntry>;
  today: string;
  busy: boolean;
  onQuickDecide: (objectId: string, request: EntraRosterRequest, successMessage: string) => void;
  onExclude: (target: AccountTarget) => void;
  onRequestRemove: (target: AccountTarget, action: RemovalAction) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const targetFor = (row: DifferenceRow): AccountTarget => ({
    objectId: row.userId,
    displayName: row.displayName,
    userPrincipalName: row.userPrincipalName,
    roles: row.roles,
  });

  const menuItemsFor = (row: DifferenceRow): MoreMenuProps["items"] => {
    const entry = rosterById.get(row.userId);
    const target = targetFor(row);
    if (row.nonMemberKind !== null) {
      if (!entry) return [];
      return [
        entry.decision === "excluded"
          ? {
            label: t("providers.entra.endExclusion"),
            variant: "destructive" as const,
            onClick: () => onRequestRemove(target, "end_exclusion"),
          }
          : {
            label: t("providers.entra.removeFromRoster"),
            variant: "destructive" as const,
            onClick: () => onRequestRemove(target, "remove"),
          },
      ];
    }
    if (row.kind === "unexpected") {
      return [
        ...(entry?.decision !== "expected"
          ? [{
            label: t("providers.entra.addToRoster"),
            onClick: () => onQuickDecide(row.userId, { change: "expected" }, t("providers.common.addedToTheRoster")),
          }]
          : []),
        {
          label: entry?.decision === "excluded" ? t("providers.entra.changeExclusion") : t("providers.entra.exclude"),
          onClick: () => onExclude(target),
        },
        ...(entry?.decision === "expected"
          ? [
            { type: "divider" as const },
            {
              label: t("providers.entra.removeFromRoster"),
              variant: "destructive" as const,
              onClick: () => onRequestRemove(target, "remove"),
            },
          ]
          : []),
        ...(entry?.decision === "excluded"
          ? [
            { type: "divider" as const },
            {
              label: t("providers.entra.endExclusion"),
              variant: "destructive" as const,
              onClick: () => onRequestRemove(target, "end_exclusion"),
            },
          ]
          : []),
      ];
    }
    if (!entry) {
      return [{
        label: t("providers.entra.addToRoster"),
        onClick: () => onQuickDecide(row.userId, { change: "expected" }, t("providers.common.addedToTheRoster")),
      }];
    }
    if (entry.decision === "excluded") {
      return [{
        label: t("providers.entra.endExclusion"),
        variant: "destructive" as const,
        onClick: () => onRequestRemove(target, "end_exclusion"),
      }];
    }
    return [{
      label: t("providers.entra.removeFromRoster"),
      variant: "destructive" as const,
      onClick: () => onRequestRemove(target, "remove"),
    }];
  };

  const accountCell = (row: DifferenceRow) => {
    const rolesText = formatEntraRoles(row.roles);
    return (
      <EntraAccountIdentity
        objectId={row.userId}
        displayName={row.displayName}
        userPrincipalName={row.userPrincipalName}
        supporting={rolesText ? <Text type="supporting" color="secondary"><bdi>{rolesText}</bdi></Text> : undefined}
      />
    );
  };

  const pendingCell = (row: DifferenceRow) => {
    const pending = pendingDifferenceNote(row, rosterById.get(row.userId), today);
    return pending && <Text type="supporting" color="secondary">{pending}</Text>;
  };

  const differenceLabel = (row: DifferenceRow) => row.nonMemberKind !== null
    ? <LifecycleText kind="entra_roster" state="not_evaluated" detail={NON_MEMBER_LABELS[row.nonMemberKind]} />
    : <LifecycleText kind="entra_roster" state={row.kind === "unexpected" ? "outside_roster" : "holds_no_role"} />;

  const menuCell = (row: DifferenceRow) => {
    const items = menuItemsFor(row);
    if (items.length === 0) return null;
    return (
      <MoreMenu
        label={t("providers.entra.rosterActionsFor", { v0: entraAccountLabel(targetFor(row)) })}
        alignment="end"
        isDisabled={busy}
        items={items}
      />
    );
  };

  const narrowColumns: TableColumn<DifferenceRow>[] = [{
    key: "difference",
    header: t("providers.common.difference"),
    width: proportional(1),
    renderCell: (row) => {
      const rolesText = formatEntraRoles(row.roles);
      return (
        <TightStack>
          <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">
            <EntraAccountIdentity
              objectId={row.userId}
              displayName={row.displayName}
              userPrincipalName={row.userPrincipalName}
              compact
            />
            {menuCell(row)}
          </InlineRow>
          {pendingCell(row)}
          {rolesText && <Text type="supporting" color="secondary"><bdi>{rolesText}</bdi></Text>}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<DifferenceRow>[] = [
    { key: "account", header: t("providers.common.account"), width: proportional(1.6, { minWidth: 0 }), renderCell: (row) => (
      <TightStack>{accountCell(row)}{pendingCell(row)}</TightStack>
    ) },
    { key: "actions", header: t("providers.common.actions"), width: pixel(96), align: "end", renderCell: menuCell },
  ];

  return (
    <Region level={3} title={t("providers.common.differences")} meta={t("providers.common.open", { v0: differences.length })}
      description={t("providers.entra.coverageStaysPartialUntilEachDifferenceIsDecided")}>
      <DifferenceGroups name={t("providers.entra.rosterDifferences")}
        rows={differences}
        groupKey={(row) => row.nonMemberKind ?? row.kind}
        label={differenceLabel}
      >
        {(group, labelledBy) => (
          <RegisterTable
            kind="log"
            aria-labelledby={labelledBy}
            data={group}
            idKey="id"
            verticalAlign="top"
            columns={columns}
            narrowColumns={narrowColumns}
          />
        )}
      </DifferenceGroups>
    </Region>
  );
}

function RosterTable({
  rows,
  today,
  busy,
  onQuickDecide,
  onExclude,
  onRequestRemove,
}: {
  rows: readonly RosterRow[];
  today: string;
  busy: boolean;
  onQuickDecide: (objectId: string, request: EntraRosterRequest, successMessage: string) => void;
  onExclude: (target: AccountTarget) => void;
  onRequestRemove: (target: AccountTarget, action: RemovalAction) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const targetFor = (row: RosterRow): AccountTarget => ({
    objectId: row.objectId,
    displayName: row.resolvedDisplayName,
    userPrincipalName: row.resolvedUpn,
    roles: row.roles,
  });

  const menuItemsFor = (row: RosterRow): MoreMenuProps["items"] => {
    const target = targetFor(row);
    if (row.nonMemberKind !== null) {
      return [
        row.decision === "excluded"
          ? {
            label: t("providers.entra.endExclusion"),
            variant: "destructive" as const,
            onClick: () => onRequestRemove(target, "end_exclusion"),
          }
          : {
            label: t("providers.entra.removeFromRoster"),
            variant: "destructive" as const,
            onClick: () => onRequestRemove(target, "remove"),
          },
      ];
    }
    if (row.decision === "expected") {
      return [
        { label: t("providers.entra.exclude"), onClick: () => onExclude(target) },
        { type: "divider" as const },
        {
          label: t("providers.entra.removeFromRoster"),
          variant: "destructive" as const,
          onClick: () => onRequestRemove(target, "remove"),
        },
      ];
    }
    return [
      {
        label: t("providers.entra.addToRoster"),
        onClick: () => onQuickDecide(row.objectId, { change: "expected" }, t("providers.common.addedToTheRoster")),
      },
      { label: t("providers.entra.changeExclusion"), onClick: () => onExclude(target) },
      { type: "divider" as const },
      {
        label: t("providers.entra.endExclusion"),
        variant: "destructive" as const,
        onClick: () => onRequestRemove(target, "end_exclusion"),
      },
    ];
  };

  const accountCell = (row: RosterRow) => {
    const rolesText = formatEntraRoles(row.roles);
    return (
      <EntraAccountIdentity
        objectId={row.objectId}
        displayName={row.resolvedDisplayName}
        userPrincipalName={row.resolvedUpn}
        supporting={rolesText ? <Text type="supporting" color="secondary"><bdi>{rolesText}</bdi></Text> : undefined}
      />
    );
  };

  const statusCell = (row: RosterRow) => {
    if (row.nonMemberKind !== null) {
      return (
        <LifecycleText
          kind="entra_roster"
          state="not_evaluated"
          detail={NON_MEMBER_LABELS[row.nonMemberKind]}
        />
      );
    }
    if (row.decision === "expected") {
      return <LifecycleText kind="entra_roster" state="checked" />;
    }
    const expired = row.expiresOn !== null && row.expiresOn < today;
    if (expired) {
      return (
        <LifecycleText
          kind="entra_roster"
          state="exclusion_expired"
          detail={row.expiresOn ? <>{t("providers.entra.ended")} <DateText value={row.expiresOn} /></> : undefined}
        />
      );
    }
    return (
      <LifecycleText
        kind="entra_roster"
        state="excluded"
        detail={row.expiresOn ? <>{t("providers.entra.until")} <DateText value={row.expiresOn} /></> : undefined}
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
          <Text type="supporting" color="secondary">{row.reason ?? carriedOverFallbackText()}</Text>
          <Text type="supporting" color="secondary"><DateText value={row.decidedAt} withTime /></Text>
        </>
      )}
    </TightStack>
  );

  const narrowStatusLine = (row: RosterRow) => {
    const actorName = row.decidedBy ? personName(row.decidedBy) : null;
    const decidedAtNode = <DateText value={row.decidedAt} withTime />;
    if (row.nonMemberKind !== null) {
      return (
        <LifecycleText
          size="supporting"
          kind="entra_roster"
          state="not_evaluated"
          detail={joinSupportingParts([NON_MEMBER_LABELS[row.nonMemberKind], actorName, decidedAtNode])}
        />
      );
    }
    if (row.decision === "expected") {
      return (
        <LifecycleText
          size="supporting"
          kind="entra_roster"
          state="checked"
          detail={joinSupportingParts([actorName, decidedAtNode])}
        />
      );
    }
    const expired = row.expiresOn !== null && row.expiresOn < today;
    if (expired) {
      return (
        <LifecycleText
          size="supporting"
          kind="entra_roster"
          state="exclusion_expired"
          detail={joinSupportingParts([
            row.expiresOn && <>{t("providers.entra.ended")} <DateText value={row.expiresOn} /></>,
            actorName,
            decidedAtNode,
          ])}
        />
      );
    }
    return (
      <LifecycleText
        size="supporting"
        kind="entra_roster"
        state="excluded"
        detail={joinSupportingParts([
          row.expiresOn && <>{t("providers.entra.until")} <DateText value={row.expiresOn} /></>,
          actorName,
          decidedAtNode,
        ])}
      />
    );
  };

  const menuCell = (row: RosterRow) => (
    <MoreMenu
      label={t("providers.entra.rosterActionsFor", { v0: entraAccountLabel(targetFor(row)) })}
      alignment="end"
      isDisabled={busy}
      items={menuItemsFor(row)}
    />
  );

  const narrowColumns: TableColumn<RosterRow>[] = [{
    key: "objectId",
    header: t("providers.common.account"),
    width: proportional(1),
    renderCell: (row) => {
      const rolesText = formatEntraRoles(row.roles);
      const reasonText = row.reason ?? (row.decidedBy === null ? carriedOverFallbackText() : null);
      const layer3 = [rolesText, reasonText].filter((part): part is string => Boolean(part));
      return (
        <TightStack>
          <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">
            <EntraAccountIdentity
              objectId={row.objectId}
              displayName={row.resolvedDisplayName}
              userPrincipalName={row.resolvedUpn}
              compact
            />
            {menuCell(row)}
          </InlineRow>
          {narrowStatusLine(row)}
          {layer3.length > 0 && (
            <Text type="supporting" color="secondary">
              {layer3.map((part, index) => (
                <Fragment key={index}>{index > 0 && " · "}<bdi>{part}</bdi></Fragment>
              ))}
            </Text>
          )}
        </TightStack>
      );
    },
  }];

  const columns: TableColumn<RosterRow>[] = [
    { key: "account", header: t("providers.common.account"), width: proportional(1.5, { minWidth: 0 }), renderCell: accountCell },
    { key: "status", header: t("providers.common.status"), width: proportional(1.2, { minWidth: 0 }), renderCell: statusCell },
    { key: "decision", header: t("providers.common.decision"), width: proportional(1.6, { minWidth: 0 }), renderCell: decisionCell },
    { key: "actions", header: t("providers.common.actions"), width: pixel(96), align: "end", renderCell: menuCell },
  ];

  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.common.administratorRoster")}
      data={rows}
      idKey="objectId"
      verticalAlign="top"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function AddAccountDrawer({
  isOpen = true,
  candidates,
  busy,
  error,
  onSave,
  onClose,
}: {
  isOpen?: boolean;
  candidates: readonly AccountTarget[];
  busy: boolean;
  error: string;
  onSave: (objectId: string, reason: string | null) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [selectedId, setSelectedId] = useState("");
  const [reason, setReason] = useState("");

  const trimmedReason = reason.trim();
  const validSelection = candidates.some((candidate) => candidate.objectId === selectedId);
  const effectiveSelectedId = validSelection ? selectedId : "";

  const { showMissing, missingStatus } = useMissingInput(validSelection ? null : ["administrator", t("providers.entra.chooseAnAdministrator")], isOpen);
  return (
    <FormDrawer
      size="wide"
      isOpen={isOpen}
      title={t("providers.entra.addAdministratorToRoster")}
      submitLabel={t("providers.entra.addToRoster")}
      isSubmitting={busy}
      isDirty={effectiveSelectedId.length > 0 || trimmedReason.length > 0}
      error={error || undefined}
      onMissing={showMissing} disabledReason={candidates.length === 0 ? t("providers.entra.noEligibleAdministratorToAdd") : undefined}
      onSubmit={() => {
        if (effectiveSelectedId) onSave(effectiveSelectedId, trimmedReason || null);
      }}
      onClose={onClose}
    >
      {candidates.length > 0 ? (
        <RadioList
          label={t("providers.common.administrator")} status={missingStatus("administrator")}
          labelTooltip={t("providers.entra.evaluatedOnTheNextRun")}
          value={effectiveSelectedId}
          onChange={setSelectedId}
          isDisabled={busy}
        >
          {candidates.map((candidate) => {
            const trimmedDisplay = candidate.displayName?.trim() || "";
            const trimmedUpn = candidate.userPrincipalName?.trim() || "";
            const label = trimmedDisplay || trimmedUpn || t("providers.entra.nameNotRead");
            const rolesText = formatEntraRoles(candidate.roles);
            const description = [
              trimmedDisplay && trimmedUpn ? trimmedUpn : null,
              rolesText || null,
              t("providers.common.id2", { v0: truncateMiddle(candidate.objectId) }),
            ].filter(Boolean).join(" · ");
            return (
              <RadioListItem
                key={candidate.objectId}
                value={candidate.objectId}
                label={label}
                description={description}
              />
            );
          })}
        </RadioList>
      ) : (
        <Text color="secondary">{t("providers.entra.noEligibleRoleHoldersRemainFromTheLatest")}</Text>
      )}
      <TextArea
        label={t("providers.common.reason")}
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

/**
 * Unconditional hook owning the Microsoft Entra ID administrator roster region, its wide form
 * drawers (`AddAccountDrawer`, `TimedExcludeDrawer`), and its removal confirmation dialog,
 * returned separately so `<Page overlays>` mounts overlays outside `.oc-page-regions`.
 */
export function useEntraRosterPanel(
  access: WorkspaceAccess,
  connection: EntraConnection | null,
  rejectScope: (failure: unknown) => boolean,
): { region: ReactNode; overlays: ReactNode } {
  const { t } = useTranslation("evidence-connectors");
  const { busy, decide, clearFailures } = useEntraRoster(access, rejectScope);
  const [addOpen, setAddOpen] = useState(false);
  const [addError, setAddError] = useState("");
  const [excluding, setExcluding] = useState<AccountTarget | null>(null);
  const [excludeError, setExcludeError] = useState("");
  const [removing, setRemoving] = useState<RemovalTarget | null>(null);
  const [removeError, setRemoveError] = useState("");
  const scopeId = sessionScopeKey(access).join("\0");

  useEffect(() => {
    setAddOpen(false);
    setAddError("");
    setExcluding(null);
    setExcludeError("");
    setRemoving(null);
    setRemoveError("");
  }, [scopeId]);

  if (!connection) {
    return { region: null, overlays: null };
  }

  const evidence = connection.result?.evidence;
  const roster = connection.roster;
  const rosterById = new Map(roster.map((entry) => [entry.objectId, entry]));
  const nonMemberKindById = buildNonMemberKinds(evidence);
  const nonMemberIds = new Set(nonMemberKindById.keys());
  const identityIndex = buildIdentityIndex(evidence, roster);
  const candidates = buildAddCandidates(evidence, rosterById, nonMemberKindById);
  const today = todayUtc();

  const differenceRows: DifferenceRow[] = (evidence?.differences ?? []).map((difference) => {
    const resolved = identityIndex.get(difference.userId);
    return {
      id: `${difference.userId}:${difference.kind}`,
      userId: difference.userId,
      kind: difference.kind,
      displayName: resolved?.displayName ?? null,
      userPrincipalName: resolved?.userPrincipalName ?? null,
      roles: resolved?.roles ?? [],
      nonMemberKind: nonMemberKindById.get(difference.userId) ?? null,
    };
  });

  const rosterRows: RosterRow[] = roster.map((entry) => {
    const resolved = identityIndex.get(entry.objectId);
    return {
      ...entry,
      resolvedDisplayName: entry.displayName?.trim() ? entry.displayName : (resolved?.displayName ?? null),
      resolvedUpn: entry.userPrincipalName?.trim() ? entry.userPrincipalName : (resolved?.userPrincipalName ?? null),
      roles: resolved?.roles ?? [],
      nonMemberKind: nonMemberKindById.get(entry.objectId) ?? null,
    };
  });

  function openAddDrawer() {
    clearFailures();
    setAddError("");
    setAddOpen(true);
  }

  function openExcludeDrawer(target: AccountTarget) {
    clearFailures();
    setExcludeError("");
    setExcluding(target);
  }

  function requestRemove(target: AccountTarget, action: RemovalAction) {
    clearFailures();
    setRemoveError("");
    setRemoving({ target, action });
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
      { mode: "drawer", successMessage: t("providers.common.addedToTheRoster") },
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
      { mode: "drawer", successMessage: editing ? t("providers.entra.exclusionSaved") : t("providers.entra.excludedFromTheCheck") },
    );
    if (result.status === "ok") setExcluding(null);
    else if (result.status === "error") setExcludeError(result.message);
  }

  async function confirmRemove() {
    if (busy || !removing) return;
    setRemoveError("");
    const successMessage = removing.action === "end_exclusion" ? t("providers.entra.exclusionEnded") : t("providers.common.removedFromTheRoster");
    const result = await decide(
      removing.target.objectId,
      { change: "removed" },
      { mode: "drawer", successMessage },
    );
    if (result.status === "ok") setRemoving(null);
    else if (result.status === "error") setRemoveError(result.message);
  }

  const empty = rosterRows.length === 0 && differenceRows.length === 0;

  const region = (
    <Region
      level={2}
      title={t("providers.common.administratorRoster")}
      meta={rosterSummaryMeta(roster, today, nonMemberIds)}
      actions={candidates.length > 0 ? (
        <Button
          label={t("providers.entra.addAccount")}
          variant="secondary"
          isDisabled={busy}
          onClick={openAddDrawer}
        />
      ) : undefined}
    >
      {empty ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={t("providers.entra.runTheCheckToListDirectoryRoleHolders")}
        >
          {t("providers.entra.noAccountsInTheRosterYet")}
        </EmptyState>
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
              onRequestRemove={requestRemove}
            />
          )}
          {rosterRows.length > 0 && (
            differenceRows.length > 0 ? (
              <Region level={3} title={t("providers.common.confirmedRoster")}>
                <RosterTable
                  rows={rosterRows}
                  today={today}
                  busy={busy}
                  onQuickDecide={handleQuickDecide}
                  onExclude={openExcludeDrawer}
                  onRequestRemove={requestRemove}
                />
              </Region>
            ) : (
              <RosterTable
                rows={rosterRows}
                today={today}
                busy={busy}
                onQuickDecide={handleQuickDecide}
                onExclude={openExcludeDrawer}
                onRequestRemove={requestRemove}
              />
            )
          )}
        </>
      )}
    </Region>
  );

  const overlays = (
    <>
      <OverlayPresence value={addOpen}>
        <AddAccountDrawer
          isOpen
          candidates={candidates}
          busy={busy}
          error={addError}
          onSave={(objectId, reason) => void submitAdd(objectId, reason)}
          onClose={() => {
            setAddOpen(false);
            setAddError("");
          }}
        />
      </OverlayPresence>
      <OverlayPresence value={excluding}>
        {(activeTarget) => {
          const current = rosterById.get(activeTarget.objectId);
          const rolesText = formatEntraRoles(activeTarget.roles);
          return (
            <TimedExcludeDrawer
              key={activeTarget.objectId}
              isOpen
              editing={current?.decision === "excluded"}
              initialReason={current?.decision === "excluded" ? (current.reason ?? "") : ""}
              initialExpiresOn={current?.decision === "excluded" ? (current.expiresOn ?? "") : ""}
              busy={busy}
              error={excludeError}
              subject={(
                <EntraAccountIdentity
                  objectId={activeTarget.objectId}
                  displayName={activeTarget.displayName}
                  userPrincipalName={activeTarget.userPrincipalName}
                  supporting={rolesText ? (
                    <Text type="supporting" color="secondary"><bdi>{rolesText}</bdi></Text>
                  ) : undefined}
                />
              )}
              onSave={(reason, expiresOn) => void submitExclude(reason, expiresOn)}
              onClose={() => {
                setExcluding(null);
                setExcludeError("");
              }}
            />
          );
        }}
      </OverlayPresence>
      <OverlayPresence value={removing}>
        {(activeRemoval) => (
          <ConfirmDialog
            isOpen
            title={activeRemoval.action === "end_exclusion"
              ? t("providers.entra.endExclusionFor", { v0: entraAccountLabel(activeRemoval.target) })
              : t("providers.entra.removeFromTheRoster", { v0: entraAccountLabel(activeRemoval.target) })}
            description={activeRemoval.action === "end_exclusion"
              ? t("providers.entra.theExclusionEndsNowAndItsRecordedReason")
              : t("providers.entra.thisAccountWillNotBeEvaluatedOnThe")}
            actionLabel={activeRemoval.action === "end_exclusion" ? t("providers.entra.endExclusion") : t("providers.entra.removeFromRoster")}
            actionVariant="destructive"
            isBusy={busy}
            error={removeError || undefined}
            onConfirm={() => void confirmRemove()}
            onClose={() => {
              setRemoving(null);
              setRemoveError("");
            }}
          />
        )}
      </OverlayPresence>
    </>
  );

  return { region, overlays };
}
