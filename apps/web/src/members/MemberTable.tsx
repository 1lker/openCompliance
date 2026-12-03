import { Avatar } from "@astryxdesign/core/Avatar";
import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CheckTimestamp } from "../WorkspaceOverview";
import { memberRoles, type MemberRow, type SignInMethod } from "./transport";

export type MemberAction = "role" | "code" | "deactivate";

function MemberIdentity({ member, isSelf }: { member: MemberRow; isSelf: boolean }) {
  const name = member.displayName ?? member.memberId;
  return (
    <HStack gap={2} vAlign="start">
      <Avatar name={name} size="sm" tooltip={false} />
      <VStack gap={0.5}>
        <Text weight="semibold" style={{ overflowWrap: "anywhere" }}><bdi>{name}</bdi>{isSelf && " · You"}</Text>
        {member.contactEmail && <Text type="supporting" style={{ overflowWrap: "anywhere" }}>{member.contactEmail}</Text>}
        <Text type="supporting"><Code size="inherit" style={{ overflowWrap: "anywhere" }}><bdi>{member.memberId}</bdi></Code></Text>
      </VStack>
    </HStack>
  );
}

function MemberStatus({ member }: { member: MemberRow }) {
  return member.role ? (
    <HStack gap={1} vAlign="center"><Icon icon="check" size="xsm" color="inherit" /><Text>Active</Text></HStack>
  ) : (
    <VStack gap={0.5}>
      <HStack gap={1} vAlign="center"><Icon icon="stop" size="xsm" color="inherit" /><Text>Ended</Text></HStack>
      {member.deactivatedAt && <Text type="supporting"><CheckTimestamp value={member.deactivatedAt} compact /></Text>}
    </VStack>
  );
}

function SignIn({ member, method }: { member: MemberRow; method: SignInMethod }) {
  if (member.role === null) return <Text type="supporting">Not available</Text>;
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

export default function MemberTable({ members, method, selfId, isDisabled, onAction }: {
  members: MemberRow[];
  method: SignInMethod;
  selfId: string;
  isDisabled: boolean;
  onAction: (member: MemberRow, action: MemberAction) => void;
}) {
  return (
    <VStack className="members-table-frame">
      <Table
        aria-label="Workspace members"
        data={members}
        idKey="memberId"
        density="compact"
        verticalAlign="top"
        columns={[
          {
            key: "member",
            header: "Member",
            width: proportional(2, { minWidth: 180 }),
            renderCell: (member) => <MemberIdentity member={member} isSelf={member.memberId === selfId} />,
          },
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
          {
            key: "actions",
            header: "Actions",
            width: pixel(72),
            renderCell: (member) => member.role && (
              <MoreMenu
                label={`Actions for ${member.displayName ?? member.memberId}`}
                size="lg"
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
          },
        ]}
      />
    </VStack>
  );
}
