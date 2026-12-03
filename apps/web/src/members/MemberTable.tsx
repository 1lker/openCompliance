import { Avatar } from "@astryxdesign/core/Avatar";
import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CheckTimestamp } from "../WorkspaceOverview";
import { memberRoles, type MemberRow, type SignInMethod } from "./transport";

export type MemberAction = "role" | "code" | "deactivate";

export function memberName(member: MemberRow) {
  return member.displayName ?? member.memberId;
}

/** Accessible name of a row's action menu; the member ID is added only where people share a name. */
export function memberActionsLabel(member: MemberRow, sharedNames: ReadonlySet<string>) {
  const name = memberName(member);
  return sharedNames.has(name) ? `Actions for ${name} (${member.memberId})` : `Actions for ${name}`;
}

export function sharedMemberNames(members: readonly MemberRow[]) {
  const seen = new Set<string>();
  const shared = new Set<string>();
  for (const member of members) {
    const name = memberName(member);
    if (seen.has(name)) shared.add(name);
    seen.add(name);
  }
  return shared;
}

function MemberIdentity({ member, isSelf, showId, isNarrow }: {
  member: MemberRow; isSelf: boolean; showId: boolean; isNarrow: boolean;
}) {
  const name = memberName(member);
  return (
    <HStack gap={2} vAlign="start">
      <Avatar name={name} size="sm" tooltip={false} />
      <VStack gap={0.5} style={{ minWidth: 0 }}>
        <Text weight="semibold" style={{ overflowWrap: "anywhere" }}>
          <bdi>{name}</bdi>{isSelf && " · You"}
          {isNarrow && <Text weight="normal"> · {member.role ? memberRoles[member.role] : "No role"}</Text>}
        </Text>
        {member.contactEmail && <Text type="supporting" style={{ overflowWrap: "anywhere" }}>{member.contactEmail}</Text>}
        {showId && member.displayName !== null && (
          <Text type="supporting"><Code size="inherit" style={{ overflowWrap: "anywhere" }}><bdi>{member.memberId}</bdi></Code></Text>
        )}
        {isNarrow && (
          <Text type="supporting">
            <MemberStatus member={member} isInline />
            {member.role && <> · <LastSignIn member={member} /></>}
          </Text>
        )}
        {member.exampleRoster && (
          <HStack as="span" gap={1} vAlign="center" data-example-roster={member.memberId}>
            <Icon icon="info" size="xsm" color="secondary" />
            <Text type="supporting">Part of the example, can't be changed</Text>
          </HStack>
        )}
      </VStack>
    </HStack>
  );
}

function MemberStatus({ member, isInline = false }: { member: MemberRow; isInline?: boolean }) {
  const label = member.role ? (
    <HStack as="span" gap={1} vAlign="center" style={{ display: "inline-flex" }}>
      <Icon icon="check" size="xsm" color="inherit" />Active
    </HStack>
  ) : (
    <HStack as="span" gap={1} vAlign="center" style={{ display: "inline-flex" }}>
      <Icon icon="stop" size="xsm" color="inherit" />Ended
    </HStack>
  );
  if (isInline) {
    return (
      <>
        {label}
        {member.deactivatedAt && <> <CheckTimestamp value={member.deactivatedAt} compact /></>}
      </>
    );
  }
  return (
    <VStack gap={0.5}>
      <Text>{label}</Text>
      {member.deactivatedAt && <Text type="supporting"><CheckTimestamp value={member.deactivatedAt} compact /></Text>}
    </VStack>
  );
}

function LastSignIn({ member }: { member: MemberRow }) {
  return member.lastSignedInAt
    ? <>Last sign-in <CheckTimestamp value={member.lastSignedInAt} compact /></>
    : <>Not signed in yet</>;
}

function SignIn({ member, method }: { member: MemberRow; method: SignInMethod }) {
  if (member.role === null) return <Text type="supporting">Not available</Text>;
  if (member.exampleRoster) return <Text>Switch role</Text>;
  if (method === "oidc") {
    return <Text>{member.identityLinked ? "Identity provider, linked" : "Identity provider, not linked"}</Text>;
  }
  return (
    <VStack gap={0.5}>
      <Text>Sign-in code</Text>
      {member.codeExpiresAt && (
        <Text type="supporting">Unused code until <CheckTimestamp value={member.codeExpiresAt} compact /></Text>
      )}
    </VStack>
  );
}

export default function MemberTable({ members, method, selfId, isNarrow, onAction }: {
  members: MemberRow[];
  method: SignInMethod;
  selfId: string;
  isNarrow: boolean;
  onAction: (member: MemberRow, action: MemberAction) => void;
}) {
  const sharedNames = sharedMemberNames(members);
  const identity: TableColumn<MemberRow> = {
    key: "member",
    header: "Member",
    width: proportional(2, { minWidth: isNarrow ? 0 : 180 }),
    renderCell: (member) => (
      <MemberIdentity member={member} isSelf={member.memberId === selfId}
        showId={sharedNames.has(memberName(member))} isNarrow={isNarrow} />
    ),
  };
  const actions: TableColumn<MemberRow> = {
    key: "actions",
    header: "Actions",
    width: pixel(72),
    renderCell: (member) => member.role && !member.exampleRoster && (
      <MoreMenu
        data-member-actions={member.memberId}
        label={memberActionsLabel(member, sharedNames)}
        size="lg"
        alignment="end"
        items={[
          { label: "Change role", onClick: () => onAction(member, "role") },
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
  const columns: TableColumn<MemberRow>[] = isNarrow ? [identity, actions] : [
    identity,
    {
      key: "role",
      header: "Role",
      width: pixel(112),
      renderCell: (member) => <Text>{member.role ? memberRoles[member.role] : "None"}</Text>,
    },
    {
      key: "status",
      header: "Status",
      width: pixel(120),
      renderCell: (member) => <MemberStatus member={member} />,
    },
    {
      key: "signIn",
      header: "Sign-in",
      width: proportional(1, { minWidth: 160 }),
      renderCell: (member) => <SignIn member={member} method={method} />,
    },
    {
      key: "lastSignIn",
      header: "Last sign-in",
      width: pixel(150),
      renderCell: (member) => member.lastSignedInAt
        ? <CheckTimestamp value={member.lastSignedInAt} compact />
        : <Text type="supporting">Not yet</Text>,
    },
    actions,
  ];
  return (
    <VStack className="members-table-frame">
      <Table aria-label="Workspace members" data={members} idKey="memberId" density="compact" verticalAlign="top"
        columns={columns} />
    </VStack>
  );
}
