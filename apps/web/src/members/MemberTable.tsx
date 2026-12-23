import { usePageGroups } from "../ui/layout/GroupedRegister";
import { Trans, useTranslation } from "react-i18next";
import { translate } from "../i18n/workspaceAdmin";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import type { WorkspaceAccess } from "../api";
import type { ReactNode } from "react";
import { distinctContactEmail, hasDisplayName } from "../people/personRecord";
import { memberLabel } from "./memberText";
import { DateText } from "../ui/DateText";
import { ContentStack, ItemLines, RegisterTable, RowHoverActions, RowSection, RowSections, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { endMembershipLabel, memberState, newLinkLabel, signInSummary, unusedLinkLabel } from "./signInLinkText";
import { memberRoleLabel, memberStandings, type MemberRow, type MemberStanding, type MemberStandingTotals, type SignInMethod } from "./transport";

export type MemberAction = "role" | "email" | "presets" | "code" | "deactivate";

/** The loaded members by standing, in the list's order: those who need an action, the active, the deactivated. A standing nobody has is left out. */
export function memberGroups(members: readonly MemberRow[]) {
  return memberStandings
    .map((standing) => ({ standing, label: translate(`members.${standing}`), members: members.filter((member) => member.standing === standing) }))
    .filter((group) => group.members.length > 0);
}

/** Accessible name of a row's action menu; the member ID is added only where people share a name. */
export function memberActionsLabel(member: MemberRow, sharedNames: ReadonlySet<string>) {
  const name = memberLabel(member);
  return sharedNames.has(name)
    ? translate("members.sharedActions", { name, id: member.memberId })
    : translate("members.actionsFor", { name });
}

/** The names that need the member ID beside them: those two members share, and "Name not set". */
function sharedMemberNames(members: readonly MemberRow[]) {
  const seen = new Set<string>();
  const shared = new Set<string>();
  for (const member of members) {
    const name = memberLabel(member);
    if (seen.has(name) || !hasDisplayName(member)) shared.add(name);
    seen.add(name);
  }
  return shared;
}

/** How a stacked entry says the member signs in, with an unused code's expiry; nothing for an ended membership. */
function signInDetail(member: MemberRow, method: SignInMethod): ReactNode {
  if (member.role === null) return null;
  if (member.exampleRoster || method === "oidc") return signInSummary(member, method);
  return (
    <>
      {signInSummary(member, method)}
      {member.codeExpiresAt && <>{"\u00a0· "}{unusedLinkLabel(member)} <CheckTimestamp value={member.codeExpiresAt} /></>}
    </>
  );
}

/**
 * The member's entry, every line under the name: the name, one supporting line (the address and, only where two
 * members share a name, the ID), the role, and, stacked, status with the sign-in state and last sign-in on one line.
 */
function MemberIdentity({ member, method, isSelf, showId, showExampleTag, isNarrow, showsRole = true, isActivePeek, peekHref, onOpenPeek }: {
  member: MemberRow;
  method: SignInMethod;
  isSelf: boolean;
  showId: boolean;
  showExampleTag: boolean;
  isNarrow: boolean;
  /** Off where the role has its own column. */
  showsRole?: boolean;
  isActivePeek: boolean;
  peekHref?: string;
  onOpenPeek?: (member: MemberRow) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const name = memberLabel(member);
  const nameNode = onOpenPeek && peekHref ? (
    <Link
      href={peekHref}
      aria-current={isActivePeek ? "true" : undefined}
      onClick={(event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
        event.preventDefault();
        event.currentTarget.focus();
        onOpenPeek(member);
      }}
    >
      <bdi>{name}</bdi>
    </Link>
  ) : (
    <bdi>{name}</bdi>
  );
  const exampleNote = showExampleTag && member.exampleRoster && member.role === null && (
    <Text type="supporting" color="secondary">
      {t("members.exampleRoster")}
    </Text>
  );
  return (
    <Person
      person={{ id: member.memberId, displayName: member.displayName ?? "", active: true }}
      nameContent={nameNode}
      markers={isSelf ? t("members.you") : undefined}
      secondary={distinctContactEmail(member.displayName, member.contactEmail)}
      showId={showId}
      lines={(
        <ItemLines>
          {showsRole && <Text type="supporting">{memberRoleLabel(member)}</Text>}
          {isNarrow && (
            <MemberStatus
              member={member}
              detail={narrowDetail(member, signInDetail(member, method))}
            />
          )}
          {isNarrow && narrowTwoFactor(member, method) && (
            <Text type="supporting" color="secondary">{narrowTwoFactor(member, method)}</Text>
          )}
          {exampleNote}
        </ItemLines>
      )}
    />
  );
}

/** Invited until the first sign-in, then active; an ended membership is a plain word. */
function MemberStatus({ member, detail }: { member: MemberRow; detail?: ReactNode }) {
  return <LifecycleText kind="member" state={memberState(member)} detail={detail} size="supporting" />;
}

/** Scheduled retention date or tombstone marker shown on deactivated member rows. */
function MemberRetentionLine({ member }: { member: MemberRow }) {
  if (member.role !== null) return null;
  if (member.tombstonedAt) {
    return <LifecycleText kind="retention" state="tombstoned" date={member.tombstonedAt} size="supporting" />;
  }
  if (member.retentionDueAt) {
    return (
      <Text type="supporting" color="secondary" hasTabularNumbers>
        <Trans ns="workspace-admin" i18nKey="members.retentionDate" components={{ date: <DateText value={member.retentionDueAt} /> }} />
      </Text>
    );
  }
  return null;
}

function narrowRetentionSummary(member: MemberRow): ReactNode {
  if (member.role !== null) return null;
  if (member.tombstonedAt) {
    return <Trans ns="workspace-admin" i18nKey="members.tombstoneDate" components={{ date: <DateText value={member.tombstonedAt} /> }} />;
  }
  if (member.retentionDueAt) {
    return <Trans ns="workspace-admin" i18nKey="members.retentionDate" components={{ date: <DateText value={member.retentionDueAt} /> }} />;
  }
  return null;
}

/** A stacked entry says the status and its dates in one sentence: how an active member signs in and when they last did, the end and retention state of an ended one. */
function narrowDetail(member: MemberRow, signIn: ReactNode): ReactNode {
  if (member.role) {
    if (!member.lastSignedInAt) return signIn ?? undefined;
    return signIn ? <>{signIn}{"\u00a0· "}<LastSignIn member={member} /></> : <LastSignIn member={member} />;
  }
  const deactivated = member.deactivatedAt ? <CheckTimestamp value={member.deactivatedAt} /> : null;
  const retention = narrowRetentionSummary(member);
  if (deactivated && retention) {
    return <>{deactivated}{"\u00a0· "}{retention}</>;
  }
  return deactivated ?? retention ?? undefined;
}

function LastSignIn({ member }: { member: MemberRow }) {
  const { t } = useTranslation("workspace-admin");
  return member.lastSignedInAt
    ? <Trans ns="workspace-admin" i18nKey="members.lastSignInDate" components={{ date: <CheckTimestamp value={member.lastSignedInAt} /> }} />
    : <>{t("members.notSignedIn")}</>;
}

/** Whether the member's latest identity provider sign-in used a second factor; nothing when unknown. */
function twoFactorText(member: MemberRow): string | null {
  if (member.secondFactor == null) return null;
  return member.secondFactor ? translate("members.used") : translate("members.notUsed");
}

/** The same fact on a stacked entry, where it has no column header to explain it. */
function narrowTwoFactor(member: MemberRow, method: SignInMethod): string | null {
  if (method !== "oidc" || member.secondFactor == null) return null;
  return member.secondFactor ? translate("members.signedInWithFactor") : translate("members.signedInWithoutFactor");
}

function SignIn({ member, method }: { member: MemberRow; method: SignInMethod }) {
  if (member.role === null || member.exampleRoster) return <Text color="secondary">{signInSummary(member, method)}</Text>;
  if (method === "oidc") return <Text>{signInSummary(member, method)}</Text>;
  return (
    <TightStack>
      <Text>{signInSummary(member, method)}</Text>
      {member.codeExpiresAt && (
        <Text type="supporting">{unusedLinkLabel(member)} <CheckTimestamp value={member.codeExpiresAt} /></Text>
      )}
    </TightStack>
  );
}

export default function MemberTable({
  members,
  totals,
  method,
  access,
  isFetching = false,
  pagination,
  activePeekId = null,
  peekHref,
  onOpenPeek,
  onAction,
}: {
  members: MemberRow[];
  /** The members of each group across every page, which the group's label counts. */
  totals: MemberStandingTotals;
  method: SignInMethod;
  access: WorkspaceAccess;
  isFetching?: boolean;
  pagination?: ReactNode;
  activePeekId?: string | null;
  peekHref?: (memberId: string) => string;
  onOpenPeek?: (member: MemberRow) => void;
  onAction: (member: MemberRow, action: MemberAction) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const peekStanding = members.find((member) => member.memberId === activePeekId)?.standing;
  // Deactivated members need no decision, so their group starts folded; the group of the open record opens.
  const { groupOpen, toggle: toggleGroup } = usePageGroups(access, "members");
  const standingOpen = (standing: MemberStanding) =>
    standing === peekStanding || groupOpen(standing, standing !== "deactivated");
  const sharedNames = sharedMemberNames(members);
  const hasActions = members.some((member) => Boolean(member.role && !member.exampleRoster));
  const hasMixedRoster = members.some((member) => member.exampleRoster)
    && members.some((member) => !member.exampleRoster);
  const actions: TableColumn<MemberRow> = {
    key: "actions",
    header: <VisuallyHidden>{t("members.actions")}</VisuallyHidden>,
    width: pixel(56),
    align: "end",
    renderCell: (member) => member.role && !member.exampleRoster && (
      <RowHoverActions>
        <MoreMenu
          data-member-actions={member.memberId}
          label={memberActionsLabel(member, sharedNames)}
          alignment="end"
          items={[
            { label: t("members.changeRole"), onClick: () => onAction(member, "role") },
            ...(member.role === "operator" ? [{ label: t("members.changePermissions"), onClick: () => onAction(member, "presets") }] : []),
            { label: t(member.contactEmail ? "members.editEmail.action" : "members.editEmail.add"), onClick: () => onAction(member, "email") },
            ...(method === "accessCode" || !member.identityLinked
              ? [{ label: newLinkLabel(member), onClick: () => onAction(member, "code") }]
              : []),
            ...(member.memberId === access.memberId ? [] : [
              { type: "divider" as const },
              { label: endMembershipLabel(member), variant: "destructive" as const, onClick: () => onAction(member, "deactivate") },
            ]),
          ]}
        />
      </RowHoverActions>
    ),
  };
  // The second factor takes the room the role needs, so there the role stays under the name.
  const hasRoleColumn = method !== "oidc";
  const memberColumn: TableColumn<MemberRow> = {
    key: "member",
    header: t("members.member"),
    width: proportional(3, { minWidth: 0 }),
    renderCell: (member) => (
      <MemberIdentity
        member={member}
        method={method}
        isSelf={member.memberId === access.memberId}
        showId={sharedNames.has(memberLabel(member))}
        showExampleTag={hasMixedRoster}
        isNarrow={false}
        showsRole={!hasRoleColumn}
        isActivePeek={activePeekId === member.memberId}
        peekHref={peekHref?.(member.memberId)}
        onOpenPeek={onOpenPeek}
      />
    ),
  };
  const signInColumn: TableColumn<MemberRow> = {
    key: "signIn",
    header: t("members.signIn"),
    width: proportional(2, { minWidth: 0 }),
    renderCell: (member) => <SignIn member={member} method={method} />,
  };
  const twoFactorColumn: TableColumn<MemberRow> = {
    key: "twoFactor",
    header: t("members.twoFactor"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (member) => twoFactorText(member) && <Text>{twoFactorText(member)}</Text>,
  };
  const roleColumn: TableColumn<MemberRow> = {
    key: "role",
    header: t("members.role"),
    width: proportional(2, { minWidth: 0 }),
    renderCell: (member) => <Text>{memberRoleLabel(member)}</Text>,
  };
  // Last sign-in sits under Status, so every column keeps room in the Settings pane.
  const columns: TableColumn<MemberRow>[] = [
    memberColumn,
    ...(hasRoleColumn ? [roleColumn] : []),
    {
      key: "status",
      header: t("members.status"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (member) => (
        <TightStack>
          <MemberStatus member={member} />
          {member.role ? (
            member.lastSignedInAt && (
              <Text type="supporting" color="secondary">
                <LastSignIn member={member} />
              </Text>
            )
          ) : (
            <>
              {member.deactivatedAt && <Text type="supporting"><CheckTimestamp value={member.deactivatedAt} /></Text>}
              <MemberRetentionLine member={member} />
              {member.lastSignedInAt && (
                <Text type="supporting" color="secondary">
                  <LastSignIn member={member} />
                </Text>
              )}
            </>
          )}
        </TightStack>
      ),
    },
    // Every example-roster member signs in the same way, so a column of that one value is left out.
    ...(members.some((member) => member.role !== null && !member.exampleRoster) ? [signInColumn] : []),
    // Only an identity provider reports a second factor; a one-time link workspace has none to show.
    ...(method === "oidc" ? [twoFactorColumn] : []),
    ...(hasActions ? [actions] : []),
  ];
  const narrowColumns: TableColumn<MemberRow>[] = [
    {
      key: "member",
      header: t("members.member"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (member) => (
        <MemberIdentity
          member={member}
          method={method}
          isSelf={member.memberId === access.memberId}
          showId={sharedNames.has(memberLabel(member))}
          showExampleTag={hasMixedRoster}
          isNarrow
          isActivePeek={activePeekId === member.memberId}
          peekHref={peekHref?.(member.memberId)}
          onOpenPeek={onOpenPeek}
        />
      ),
    },
    ...(hasActions ? [actions] : []),
  ];
  const table = (label: string, rows: MemberRow[]) => (
    <RegisterTable
      kind="records"
      aria-label={label}
      aria-busy={isFetching}
      data={rows}
      idKey="memberId"
      verticalAlign="top"
      textOverflow="wrap"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
  return (
    <ContentStack>
      <RowSections>
        {memberGroups(members).map((group) => (
          <RowSection
            key={group.standing}
            label={group.label}
            count={totals[group.standing]}
            isOpen={standingOpen(group.standing)}
            onOpenChange={(isOpen) => toggleGroup(group.standing, isOpen)}
          >
            {table(group.label, group.members)}
          </RowSection>
        ))}
      </RowSections>
      {pagination}
    </ContentStack>
  );
}
