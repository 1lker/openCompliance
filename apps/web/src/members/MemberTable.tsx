import { Avatar } from "@astryxdesign/core/Avatar";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { distinctContactEmail, hasDisplayName, memberLabel } from "../people/personRecord";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { InlineFacts, InlineRow, ItemLines, RegisterTable, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { memberRoles, presetLabels, type MemberRow, type SignInMethod } from "./transport";

export type MemberAction = "role" | "presets" | "code" | "deactivate";

/** Accessible name of a row's action menu; the member ID is added only where people share a name. */
export function memberActionsLabel(member: MemberRow, sharedNames: ReadonlySet<string>) {
  const name = memberLabel(member);
  return sharedNames.has(name) ? `Actions for ${name} (${member.memberId})` : `Actions for ${name}`;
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

function NarrowSignIn({ member, method }: {
  member: MemberRow; method: SignInMethod;
}) {
  if (member.role === null) return null;
  if (member.exampleRoster) {
    return (
      <Text type="supporting" color="secondary">
        Example roster
      </Text>
    );
  }
  if (method === "oidc") {
    return (
      <Text type="supporting" color="secondary">
        {member.identityLinked ? "Identity provider, linked" : "Identity provider, not linked"}
      </Text>
    );
  }
  return (
    <Text type="supporting" color="secondary">
      Sign-in code
      {member.codeExpiresAt && <>{"\u00a0· "}Unused code until <CheckTimestamp value={member.codeExpiresAt} /></>}
    </Text>
  );
}

/**
 * The member's entry. Three layers at most: the name (with role when narrow), one supporting line (the address and,
 * only where two members share a name, the ID), and, narrow, status with its date and sign-in state; on compact
 * viewports (640–1023 px) the role folds here so the remaining columns keep room.
 */
function MemberIdentity({ member, method, isSelf, showId, showExampleTag, isCompact, isNarrow, isActivePeek, peekHref, onOpenPeek }: {
  member: MemberRow;
  method: SignInMethod;
  isSelf: boolean;
  showId: boolean;
  showExampleTag: boolean;
  isCompact: boolean;
  isNarrow: boolean;
  isActivePeek: boolean;
  peekHref?: string;
  onOpenPeek?: (member: MemberRow) => void;
}) {
  const name = memberLabel(member);
  const avatar = <Avatar name={member.displayName?.trim() || undefined} size="sm" tooltip={false} />;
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
      <Text weight="semibold"><bdi>{name}</bdi></Text>
    </Link>
  ) : (
    <Text weight="semibold"><bdi>{name}</bdi></Text>
  );
  const heading = (
    <InlineRow vAlign="center">
      {nameNode}
      {isSelf && <Text type="supporting" color="secondary">You</Text>}
      {isNarrow && <Text type="supporting" color="secondary">{narrowRole(member)}</Text>}
    </InlineRow>
  );
  const contactEmail = distinctContactEmail(member.displayName, member.contactEmail);
  const details = (contactEmail || showId) && (
    <InlineFacts
      items={[
        contactEmail || false,
        showId ? <bdi>{member.memberId}</bdi> : false,
      ]}
    />
  );
  const exampleNote = showExampleTag && member.exampleRoster && member.role === null && (
    <Text type="supporting" color="secondary">
      Example roster
    </Text>
  );
  if (isNarrow) {
    return (
      <ItemLines>
        <InlineRow vAlign="center" wrap="nowrap" fill="end">
          {avatar}
          {heading}
        </InlineRow>
        {details}
        <TightStack>
          <MemberStatus member={member} detail={narrowDetail(member)} />
          <NarrowSignIn member={member} method={method} />
        </TightStack>
        {exampleNote}
      </ItemLines>
    );
  }
  return (
    <InlineRow vAlign="start" wrap="nowrap" fill="end">
      {avatar}
      <ItemLines>
        {heading}
        {details}
        {isCompact && <Text type="supporting" color="secondary">{narrowRole(member)}</Text>}
        {exampleNote}
      </ItemLines>
    </InlineRow>
  );
}

/** The role on a narrow row's first line: an operator's presets name what they do. */
function narrowRole(member: MemberRow) {
  if (!member.role) return "No role";
  return member.role === "operator" && member.presets?.length ? presetLabels(member.presets) : memberRoles[member.role];
}

/** Active is on; an ended membership is a plain word. */
function MemberStatus({ member, detail }: { member: MemberRow; detail?: ReactNode }) {
  return <LifecycleText kind="member" state={member.role ? "active" : "ended"} detail={detail} />;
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
        Retention due <DateText value={member.retentionDueAt} />
      </Text>
    );
  }
  return null;
}

function narrowRetentionSummary(member: MemberRow): ReactNode {
  if (member.role !== null) return null;
  if (member.tombstonedAt) {
    return <>Tombstoned <DateText value={member.tombstonedAt} /></>;
  }
  if (member.retentionDueAt) {
    return <>Retention due <DateText value={member.retentionDueAt} /></>;
  }
  return null;
}

/** A narrow entry says the status and its date in one sentence: the last sign-in of an active member, the end and retention state of an ended one. */
function narrowDetail(member: MemberRow): ReactNode {
  if (member.role) return <LastSignIn member={member} />;
  const deactivated = member.deactivatedAt ? <CheckTimestamp value={member.deactivatedAt} /> : null;
  const retention = narrowRetentionSummary(member);
  if (deactivated && retention) {
    return <>{deactivated}{"\u00a0· "}{retention}</>;
  }
  return deactivated ?? retention ?? undefined;
}

function LastSignIn({ member }: { member: MemberRow }) {
  return member.lastSignedInAt
    ? <>Last sign-in <CheckTimestamp value={member.lastSignedInAt} /></>
    : <>Not signed in yet</>;
}

function SignIn({ member, method }: { member: MemberRow; method: SignInMethod }) {
  if (member.role === null) return <Text color="secondary">Not available</Text>;
  if (member.exampleRoster) return <Text color="secondary">Example roster</Text>;
  if (method === "oidc") {
    return <Text>{member.identityLinked ? "Identity provider, linked" : "Identity provider, not linked"}</Text>;
  }
  return (
    <TightStack>
      <Text>Sign-in code</Text>
      {member.codeExpiresAt && (
        <Text type="supporting">Unused code until <CheckTimestamp value={member.codeExpiresAt} /></Text>
      )}
    </TightStack>
  );
}

export default function MemberTable({
  members,
  method,
  selfId,
  isFetching = false,
  pagination,
  activePeekId = null,
  peekHref,
  onOpenPeek,
  onAction,
}: {
  members: MemberRow[];
  method: SignInMethod;
  selfId: string;
  isFetching?: boolean;
  pagination?: ReactNode;
  activePeekId?: string | null;
  peekHref?: (memberId: string) => string;
  onOpenPeek?: (member: MemberRow) => void;
  onAction: (member: MemberRow, action: MemberAction) => void;
}) {
  const isCompact = useIsCompact();
  const sharedNames = sharedMemberNames(members);
  const hasActions = members.some((member) => Boolean(member.role && !member.exampleRoster));
  const hasMixedRoster = members.some((member) => member.exampleRoster)
    && members.some((member) => !member.exampleRoster);
  const actions: TableColumn<MemberRow> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    renderCell: (member) => member.role && !member.exampleRoster && (
      <MoreMenu
        data-member-actions={member.memberId}
        label={memberActionsLabel(member, sharedNames)}
        alignment="end"
        items={[
          { label: "Change role", onClick: () => onAction(member, "role") },
          ...(member.role === "operator" ? [{ label: "Change permissions", onClick: () => onAction(member, "presets") }] : []),
          ...(method === "accessCode"
            ? [{ label: "Issue new sign-in code", onClick: () => onAction(member, "code") }]
            : []),
          ...(member.memberId === selfId ? [] : [
            { type: "divider" as const },
            { label: "Deactivate", variant: "destructive" as const, onClick: () => onAction(member, "deactivate") },
          ]),
        ]}
      />
    ),
  };
  const memberColumn: TableColumn<MemberRow> = {
    key: "member",
    header: "Member",
    width: proportional(2, { minWidth: 0 }),
    renderCell: (member) => (
      <MemberIdentity
        member={member}
        method={method}
        isSelf={member.memberId === selfId}
        showId={sharedNames.has(memberLabel(member))}
        showExampleTag={hasMixedRoster}
        isCompact={isCompact}
        isNarrow={false}
        isActivePeek={activePeekId === member.memberId}
        peekHref={peekHref?.(member.memberId)}
        onOpenPeek={onOpenPeek}
      />
    ),
  };
  const signInColumn: TableColumn<MemberRow> = {
    key: "signIn",
    header: "Sign-in",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (member) => <SignIn member={member} method={method} />,
  };
  // Below 1024 px (tablet and 200% zoom), fold Role into Member and Last sign-in into Status
  // so Member, Status, Sign-in and Actions each keep room without horizontal scroll.
  const columns: TableColumn<MemberRow>[] = isCompact
    ? [
      memberColumn,
      {
        key: "status",
        header: "Status",
        width: proportional(1, { minWidth: 0 }),
        renderCell: (member) => (
          <TightStack>
            <MemberStatus member={member} />
            {member.role ? (
              <Text type="supporting" color="secondary">
                <LastSignIn member={member} />
              </Text>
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
      signInColumn,
      ...(hasActions ? [actions] : []),
    ]
    : [
      memberColumn,
      {
        key: "role",
        header: "Role",
        width: proportional(1, { minWidth: 0 }),
        renderCell: (member) => (
          <TightStack>
            <Text>{member.role ? memberRoles[member.role] : "None"}</Text>
            {member.role === "operator" && member.presets?.length ? <Text type="supporting">{presetLabels(member.presets)}</Text> : null}
          </TightStack>
        ),
      },
      {
        key: "status",
        header: "Status",
        width: proportional(1, { minWidth: 0 }),
        renderCell: (member) => (
          <TightStack>
            <MemberStatus member={member} />
            {member.deactivatedAt && <Text type="supporting"><CheckTimestamp value={member.deactivatedAt} /></Text>}
            <MemberRetentionLine member={member} />
          </TightStack>
        ),
      },
      signInColumn,
      {
        key: "lastSignIn",
        header: "Last sign-in",
        width: proportional(1, { minWidth: 0 }),
        renderCell: (member) => member.lastSignedInAt
          ? <CheckTimestamp value={member.lastSignedInAt} />
          : <Text color="secondary">Not yet</Text>,
      },
      ...(hasActions ? [actions] : []),
    ];
  const narrowColumns: TableColumn<MemberRow>[] = [
    {
      key: "member",
      header: "Member",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (member) => (
        <MemberIdentity
          member={member}
          method={method}
          isSelf={member.memberId === selfId}
          showId={sharedNames.has(memberLabel(member))}
          showExampleTag={hasMixedRoster}
          isCompact={false}
          isNarrow
          isActivePeek={activePeekId === member.memberId}
          peekHref={peekHref?.(member.memberId)}
          onOpenPeek={onOpenPeek}
        />
      ),
    },
    ...(hasActions ? [actions] : []),
  ];
  return (
    <RegisterTable
      kind="records"
      aria-label="Workspace members"
      aria-busy={isFetching}
      data={members}
      idKey="memberId"
      verticalAlign="top"
      textOverflow="wrap"
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={pagination}
    />
  );
}
