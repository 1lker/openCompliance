import { Avatar } from "@astryxdesign/core/Avatar";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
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
export function sharedMemberNames(members: readonly MemberRow[]) {
  const seen = new Set<string>();
  const shared = new Set<string>();
  for (const member of members) {
    const name = memberLabel(member);
    if (seen.has(name) || !hasDisplayName(member)) shared.add(name);
    seen.add(name);
  }
  return shared;
}

/** One fact of a supporting line. Facts that share a line are joined by "·"; the mark never begins or ends a line. */
function Fact({ children }: { children: ReactNode }) {
  return (
    <span className="oc-fact">
      <span className="oc-fact-mark" aria-hidden="true">·</span>
      {children}
    </span>
  );
}

/**
 * The member's entry. Three layers at most: the name with the role, one supporting line (the address and, only where
 * two members share a name, the ID), and, narrow, the status with its date as the same sentence.
 */
function MemberIdentity({ member, isSelf, showId, isNarrow }: {
  member: MemberRow; isSelf: boolean; showId: boolean; isNarrow: boolean;
}) {
  const name = memberLabel(member);
  return (
    <HStack gap={2} vAlign="start">
      <Avatar name={member.displayName?.trim() || undefined} size="sm" tooltip={false} />
      <VStack gap={0.5} style={{ minWidth: 0 }}>
        <Text weight="semibold" style={{ overflowWrap: "anywhere" }}>
          <bdi>{name}</bdi>{isSelf && "\u00a0·\u00a0You"}
          {isNarrow && <Text weight="normal">{"\u00a0·\u00a0"}{narrowRole(member)}</Text>}
        </Text>
        {(member.contactEmail || showId) && (
          <Text type="supporting" className="oc-facts-line">
            {member.contactEmail && <Fact>{member.contactEmail}</Fact>}
            {showId && <Fact><bdi>{member.memberId}</bdi></Fact>}
          </Text>
        )}
        {isNarrow && <MemberStatus member={member} detail={narrowDetail(member)} />}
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

/** The role on a narrow row's first line: an operator's presets name what they do. */
function narrowRole(member: MemberRow) {
  if (!member.role) return "No role";
  return member.role === "operator" && member.presets?.length ? presetLabels(member.presets) : memberRoles[member.role];
}

/** Active is on; an ended membership is a plain word. */
function MemberStatus({ member, detail }: { member: MemberRow; detail?: ReactNode }) {
  return <LifecycleText kind="member" state={member.role ? "active" : "ended"} detail={detail} />;
}

/** A narrow entry says the status and its date in one sentence: the last sign-in of an active member, the end of an ended one. */
function narrowDetail(member: MemberRow) {
  if (member.role) return <LastSignIn member={member} />;
  return member.deactivatedAt ? <CheckTimestamp value={member.deactivatedAt} /> : undefined;
}

function LastSignIn({ member }: { member: MemberRow }) {
  return member.lastSignedInAt
    ? <>Last sign-in <CheckTimestamp value={member.lastSignedInAt} /></>
    : <>Not signed in yet</>;
}

function SignIn({ member, method }: { member: MemberRow; method: SignInMethod }) {
  if (member.role === null) return <Text color="secondary">Not available</Text>;
  if (member.exampleRoster) return <Text>Switch role</Text>;
  if (method === "oidc") {
    return <Text>{member.identityLinked ? "Identity provider, linked" : "Identity provider, not linked"}</Text>;
  }
  return (
    <VStack gap={0.5}>
      <Text>Sign-in code</Text>
      {member.codeExpiresAt && (
        <Text type="supporting">Unused code until <CheckTimestamp value={member.codeExpiresAt} /></Text>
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
    width: proportional(1),
    renderCell: (member) => (
      <MemberIdentity member={member} isSelf={member.memberId === selfId}
        showId={sharedNames.has(memberLabel(member))} isNarrow={isNarrow} />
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
          ...(member.role === "operator" ? [{ label: "Change presets", onClick: () => onAction(member, "presets") }] : []),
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
      width: proportional(1, { minWidth: 160 }),
      renderCell: (member) => (
        <VStack gap={0}>
          <Text>{member.role ? memberRoles[member.role] : "None"}</Text>
          {member.role === "operator" && member.presets?.length ? <Text type="supporting">{presetLabels(member.presets)}</Text> : null}
        </VStack>
      ),
    },
    {
      key: "status",
      header: "Status",
      width: pixel(120),
      renderCell: (member) => (
        <VStack gap={0.5}>
          <MemberStatus member={member} />
          {member.deactivatedAt && <Text type="supporting"><CheckTimestamp value={member.deactivatedAt} /></Text>}
        </VStack>
      ),
    },
    {
      key: "signIn",
      header: "Sign-in",
      width: pixel(120),
      renderCell: (member) => <SignIn member={member} method={method} />,
    },
    {
      key: "lastSignIn",
      header: "Last sign-in",
      width: pixel(120),
      renderCell: (member) => member.lastSignedInAt
        ? <CheckTimestamp value={member.lastSignedInAt} />
        : <Text color="secondary">Not yet</Text>,
    },
    actions,
  ];
  return (
    <VStack className="members-table-frame oc-whole-times">
      <Table aria-label="Workspace members" data={members} idKey="memberId" density="compact" verticalAlign="top"
        columns={columns} />
    </VStack>
  );
}
