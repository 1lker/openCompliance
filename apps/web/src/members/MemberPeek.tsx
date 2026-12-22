import { Trans, useTranslation } from "react-i18next";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { memberLabel } from "./memberText";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import type { OcIconName } from "../ui/icons";
import { EmptyState, Facts, ListRow, RowGoEnd, Rows } from "../ui/layout";
import { RowTile } from "../ui/layout/RowFacts";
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

  const recordLinks: Array<{ label: string; icon: OcIconName; href: string }> = [];
  if (!lacksViewCapability(access, "controls")) {
    recordLinks.push({
      label: t("members.ownedControls"),
      icon: "oc:controls",
      href: workspaceHref("controls", { owner: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "vendors")) {
    recordLinks.push({
      label: t("members.ownedVendors"),
      icon: "oc:workspace",
      href: workspaceHref("vendors", { owner: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "vulnerabilities")) {
    recordLinks.push({
      label: t("members.assignedVulnerabilities"),
      icon: "oc:findings",
      href: workspaceHref("vulnerabilities", { ownerMemberId: member.memberId }),
    });
  }
  if (!lacksViewCapability(access, "activity")) {
    recordLinks.push({
      label: t("members.activity"),
      icon: "oc:activityLog",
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
          <MetadataListItem label={t("members.status")} icon={<Icon icon="oc:active" size="sm" color="secondary" />}>
            <LifecycleText kind="member" state={memberState(member)} />
          </MetadataListItem>
          <MetadataListItem label={t("members.role")} icon={<Icon icon="oc:members" size="sm" color="secondary" />}>
            <Text>{member.role ? memberRoles[member.role] : t("members.none")}</Text>
          </MetadataListItem>
          {member.role === "operator" && member.presets?.length ? (
            <MetadataListItem label={t("members.permissions")} icon={<Icon icon="oc:controls" size="sm" color="secondary" />}>
              <Text>{presetLabels(member.presets, member.customRoleName)}</Text>
            </MetadataListItem>
          ) : null}
          {member.contactEmail && (
            <MetadataListItem label={t("members.contactEmail")} icon={<Icon icon="oc:markMail" size="sm" color="secondary" />}>
              <Text><bdi>{member.contactEmail}</bdi></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("members.signIn")} icon={<Icon icon="oc:apiTokens" size="sm" color="secondary" />}>
            <Text>{signInSummary(member, method)}</Text>
          </MetadataListItem>
          {member.role !== null && !member.exampleRoster && member.codeExpiresAt && (
            <MetadataListItem label={member.lastSignedInAt === null ? t("members.invitation") : t("members.unusedLink")} icon={<Icon icon="oc:sent" size="sm" color="secondary" />}>
              <Text hasTabularNumbers><Trans ns="workspace-admin" i18nKey="members.expires" components={{ date: <CheckTimestamp value={member.codeExpiresAt} /> }} /></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("members.lastSignIn")} icon={<Icon icon="oc:activityLog" size="sm" color="secondary" />}>
            {member.lastSignedInAt
              ? <Text hasTabularNumbers><CheckTimestamp value={member.lastSignedInAt} /></Text>
              : <Text color="secondary">{t("members.notYet")}</Text>}
          </MetadataListItem>
          {member.deactivatedAt && (
            <MetadataListItem label={t("members.deactivated")} icon={<Icon icon="oc:ended" size="sm" color="secondary" />}>
              <Text hasTabularNumbers><CheckTimestamp value={member.deactivatedAt} /></Text>
            </MetadataListItem>
          )}
          {member.role === null && member.tombstonedAt && (
            <MetadataListItem label={t("members.retention")} icon={<Icon icon="oc:evidenceRetention" size="sm" color="secondary" />}>
              <LifecycleText kind="retention" state="tombstoned" date={member.tombstonedAt} />
            </MetadataListItem>
          )}
          {member.role === null && !member.tombstonedAt && member.retentionDueAt && (
            <MetadataListItem label={t("members.retentionDue")} icon={<Icon icon="oc:evidenceRetention" size="sm" color="secondary" />}>
              <Text hasTabularNumbers><DateText value={member.retentionDueAt} /></Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("members.id")} icon={<Icon icon="oc:markDirectory" size="sm" color="secondary" />}>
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
              <ListRow key={item.label} leading={<RowTile icon={item.icon} />} title={item.label} href={item.href} status={<RowGoEnd />} />
            ))}
          </Rows>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}
