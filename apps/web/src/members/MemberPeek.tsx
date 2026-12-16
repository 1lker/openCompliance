import { Trans, useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { memberLabel } from "./memberText";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { EmptyState, Facts, ListRow, Rows } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { LifecycleText } from "../ui/status/LifecycleText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { MemberAction } from "./MemberTable";
import { endMembershipLabel, memberState, newLinkLabel, signInSummary } from "./signInLinkText";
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
  const { t } = useTranslation("workspace-admin");
  if (member === null) {
    return (
      <PeekPanel
        isOpen
        title={t("members.member")}
        onClose={onClose}
        focusKey={`member-${peekId}`}
      >
        <EmptyState
          variant="first-use"
          placement="region"
          hint={t("members.findMember")}
        >
          {t("members.missingMember")}
        </EmptyState>
      </PeekPanel>
    );
  }

  const isSelf = member.memberId === access.memberId;
  const canManage = Boolean(member.role && !member.exampleRoster);
  const name = memberLabel(member);

  const headerEndContent = canManage ? (
    <MoreMenu
      label={t("members.moreActions", { name })}
      alignment="end"
      items={[
        { label: t("members.changeRole"), onClick: () => onAction(member, "role", true) },
        ...(member.role === "operator"
          ? [{ label: t("members.changePermissions"), onClick: () => onAction(member, "presets", true) }]
          : []),
        ...(method === "accessCode" || !member.identityLinked
          ? [{ label: newLinkLabel(member), onClick: () => onAction(member, "code", true) }]
          : []),
        ...(isSelf
          ? []
          : [
            { type: "divider" as const },
            { label: endMembershipLabel(member), variant: "destructive" as const, onClick: () => onAction(member, "deactivate", true) },
          ]),
      ]}
    />
  ) : undefined;

  const recordLinks: Array<{ label: string; href: string }> = [];
  if (!lacksViewCapability(access, "controls")) {
    recordLinks.push({
      label: t("members.ownedControls"),
      href: workspaceHref("controls", { owner: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "vendors")) {
    recordLinks.push({
      label: t("members.ownedVendors"),
      href: workspaceHref("vendors", { owner: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "vulnerabilities")) {
    recordLinks.push({
      label: t("members.assignedVulnerabilities"),
      href: workspaceHref("vulnerabilities", { ownerMemberId: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "activity")) {
    recordLinks.push({
      label: t("members.activity"),
      href: workspaceHref("activity", { actor: member.memberId }),
    });
  }

  return (
    <PeekPanel
      isOpen
      wholeTimes
      title={isSelf ? t("members.self", { name }) : name}
      subtitle={t("members.workspaceMember")}
      headerEndContent={headerEndContent}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={member.memberId}
    >
      <PeekBlock title={t("members.details")}>
        <Facts placement="peek">
          <MetadataListItem label={t("members.status")}>
            <LifecycleText kind="member" state={memberState(member)} />
          </MetadataListItem>
          <MetadataListItem label={t("members.role")}>
            <Text>{member.role ? memberRoles[member.role] : t("members.none")}</Text>
          </MetadataListItem>
          {member.role === "operator" && member.presets?.length ? (
            <MetadataListItem label={t("members.permissions")}>
              <Text>{presetLabels(member.presets, member.customRoleName)}</Text>
            </MetadataListItem>
          ) : null}
          {member.contactEmail && (
            <MetadataListItem label={t("members.contactEmail")}>
              <Text><bdi>{member.contactEmail}</bdi></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("members.signIn")}>
            <Text>{signInSummary(member, method)}</Text>
          </MetadataListItem>
          {member.role !== null && !member.exampleRoster && member.codeExpiresAt && (
            <MetadataListItem label={member.lastSignedInAt === null ? t("members.invitation") : t("members.unusedLink")}>
              <Text hasTabularNumbers><Trans ns="workspace-admin" i18nKey="members.expires" components={{ date: <CheckTimestamp value={member.codeExpiresAt} /> }} /></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("members.lastSignIn")}>
            {member.lastSignedInAt
              ? <Text hasTabularNumbers><CheckTimestamp value={member.lastSignedInAt} /></Text>
              : <Text color="secondary">{t("members.notYet")}</Text>}
          </MetadataListItem>
          {member.deactivatedAt && (
            <MetadataListItem label={t("members.deactivated")}>
              <Text hasTabularNumbers><CheckTimestamp value={member.deactivatedAt} /></Text>
            </MetadataListItem>
          )}
          {member.role === null && member.tombstonedAt && (
            <MetadataListItem label={t("members.retention")}>
              <LifecycleText kind="retention" state="tombstoned" date={member.tombstonedAt} />
            </MetadataListItem>
          )}
          {member.role === null && !member.tombstonedAt && member.retentionDueAt && (
            <MetadataListItem label={t("members.retentionDue")}>
              <Text hasTabularNumbers><DateText value={member.retentionDueAt} /></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("members.id")}>
            <Identifier value={member.memberId} label={t("members.idLabel")} />
          </MetadataListItem>
        </Facts>
        {member.exampleRoster && (
          <Text type="supporting" color="secondary">
            {t("members.exampleHint")}
          </Text>
        )}
      </PeekBlock>
      {recordLinks.length > 0 && (
        <PeekBlock title={t("members.records")}>
          <Rows aria-label={t("members.memberRecords")}>
            {recordLinks.map((item) => (
              <ListRow key={item.label} title={item.label} href={item.href} />
            ))}
          </Rows>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}
