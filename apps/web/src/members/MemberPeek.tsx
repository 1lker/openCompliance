import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { memberLabel } from "../people/personRecord";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Facts, Rows } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { MemberAction } from "./MemberTable";
import { memberRoles, presetLabels, type MemberRow, type SignInMethod } from "./transport";

export const MEMBER_PEEK_PREFIX = "member:";

export function formatMemberPeekParam(memberId: string): string {
  return `${MEMBER_PEEK_PREFIX}${memberId}`;
}

export function parseMemberPeekParam(value: string | null): string | null {
  if (!value || !value.startsWith(MEMBER_PEEK_PREFIX)) return null;
  const id = value.slice(MEMBER_PEEK_PREFIX.length).trim();
  return id.length > 0 ? id : null;
}

function signInSummary(member: MemberRow, method: SignInMethod): string {
  if (member.role === null) return "Not available";
  if (member.exampleRoster) return "Example roster";
  if (method === "oidc") {
    return member.identityLinked ? "Identity provider, linked" : "Identity provider, not linked";
  }
  return "Sign-in code";
}

function memberSubtitle(member: MemberRow): string {
  if (!member.role) return "No role";
  if (member.role === "operator" && member.presets?.length) {
    return `${memberRoles[member.role]} · ${presetLabels(member.presets)}`;
  }
  return memberRoles[member.role];
}

export function MemberPeek({
  peekId,
  member,
  access,
  method,
  onAction,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
}: {
  peekId: string | null;
  member: MemberRow | null;
  access: WorkspaceAccess;
  method: SignInMethod;
  onAction: (member: MemberRow, action: MemberAction, fromPeek?: boolean) => void;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
}) {
  const active = peekId !== null ? { peekId, member } : null;
  return (
    <OverlayPresence value={active}>
      {(current) => (
        <MemberPeekBody
          peekId={current.peekId}
          member={current.member}
          access={access}
          method={method}
          onAction={onAction}
          onClose={onClose}
          onPrevious={onPrevious}
          onNext={onNext}
          hasNavigation={hasNavigation}
        />
      )}
    </OverlayPresence>
  );
}

function MemberPeekBody({
  peekId,
  member,
  access,
  method,
  onAction,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
}: {
  peekId: string;
  member: MemberRow | null;
  access: WorkspaceAccess;
  method: SignInMethod;
  onAction: (member: MemberRow, action: MemberAction, fromPeek?: boolean) => void;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
}) {
  if (member === null) {
    return (
      <PeekPanel
        isOpen
        title="Member"
        onClose={onClose}
        focusKey={`member-${peekId}`}
      >
        <EmptyState
          isCompact
          headingLevel={3}
          title="Member not on this page"
          description="Return to the members list or search by name to find this member."
        />
      </PeekPanel>
    );
  }

  const isSelf = member.memberId === access.memberId;
  const canManage = Boolean(member.role && !member.exampleRoster);
  const name = memberLabel(member);

  const headerEndContent = canManage ? (
    <MoreMenu
      label={`More actions for ${name}`}
      alignment="end"
      items={[
        { label: "Change role", onClick: () => onAction(member, "role", true) },
        ...(member.role === "operator"
          ? [{ label: "Change permissions", onClick: () => onAction(member, "presets", true) }]
          : []),
        ...(method === "accessCode"
          ? [{ label: "Issue new sign-in code", onClick: () => onAction(member, "code", true) }]
          : []),
        ...(isSelf
          ? []
          : [
            { type: "divider" as const },
            { label: "Deactivate", variant: "destructive" as const, onClick: () => onAction(member, "deactivate", true) },
          ]),
      ]}
    />
  ) : undefined;

  const recordLinks: Array<{ label: string; href: string }> = [];
  if (!lacksViewCapability(access, "controls")) {
    recordLinks.push({
      label: "Owned controls",
      href: workspaceHref("controls", { owner: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "vendors")) {
    recordLinks.push({
      label: "Owned vendors",
      href: workspaceHref("vendors", { owner: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "vulnerabilities")) {
    recordLinks.push({
      label: "Assigned vulnerabilities",
      href: workspaceHref("vulnerabilities", { ownerMemberId: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "activity")) {
    recordLinks.push({
      label: "Activity log",
      href: workspaceHref("activity", { actor: member.memberId }),
    });
  }

  return (
    <PeekPanel
      isOpen
      wholeTimes
      title={isSelf ? `${name} (You)` : name}
      subtitle={memberSubtitle(member)}
      headerEndContent={headerEndContent}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={member.memberId}
    >
      <PeekBlock title="Details">
        <Facts placement="peek">
          <MetadataListItem label="Status">
            <LifecycleText kind="member" state={member.role ? "active" : "ended"} />
          </MetadataListItem>
          <MetadataListItem label="Role">
            <Text>{member.role ? memberRoles[member.role] : "None"}</Text>
          </MetadataListItem>
          {member.role === "operator" && member.presets?.length ? (
            <MetadataListItem label="Permissions">
              <Text>{presetLabels(member.presets)}</Text>
            </MetadataListItem>
          ) : null}
          {member.contactEmail && (
            <MetadataListItem label="Contact email">
              <Text><bdi>{member.contactEmail}</bdi></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label="Sign-in">
            <Text>{signInSummary(member, method)}</Text>
          </MetadataListItem>
          {member.role !== null && !member.exampleRoster && method === "accessCode" && member.codeExpiresAt && (
            <MetadataListItem label="Unused sign-in code">
              <Text hasTabularNumbers>Expires <CheckTimestamp value={member.codeExpiresAt} /></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label="Last sign-in">
            {member.lastSignedInAt
              ? <Text hasTabularNumbers><CheckTimestamp value={member.lastSignedInAt} /></Text>
              : <Text color="secondary">Not yet</Text>}
          </MetadataListItem>
          {member.deactivatedAt && (
            <MetadataListItem label="Deactivated">
              <Text hasTabularNumbers><CheckTimestamp value={member.deactivatedAt} /></Text>
            </MetadataListItem>
          )}
          {member.role === null && member.tombstonedAt && (
            <MetadataListItem label="Retention">
              <LifecycleText kind="retention" state="tombstoned" date={member.tombstonedAt} />
            </MetadataListItem>
          )}
          {member.role === null && !member.tombstonedAt && member.retentionDueAt && (
            <MetadataListItem label="Retention due">
              <Text hasTabularNumbers><DateText value={member.retentionDueAt} /></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label="Member ID">
            <Identifier value={member.memberId} label="member ID" />
          </MetadataListItem>
        </Facts>
        {member.exampleRoster && (
          <Text type="supporting" color="secondary">
            Example roster members belong to this preview workspace and cannot be edited. Switch roles from the account menu.
          </Text>
        )}
      </PeekBlock>
      {recordLinks.length > 0 && (
        <PeekBlock title="Records and activity">
          <Rows aria-label="Member records and activity">
            {recordLinks.map((item) => (
              <ListItem
                key={item.label}
                label={<Link href={item.href} hasUnderline>{item.label}</Link>}
              />
            ))}
          </Rows>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}
