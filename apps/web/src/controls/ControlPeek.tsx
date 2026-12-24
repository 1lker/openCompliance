import { Icon } from "@astryxdesign/core/Icon";
import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { frameworkNames } from "../framework-packs/frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts, InlineRow, PageFailure } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { RecordSections } from "../ui/overlay/RecordSections";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { changesControl } from "../workspace-session/capabilities";
import { applicabilityLabel, ControlEvidenceState, NextReview, nextReviewDate } from "./ControlFields";
import { ControlPeekNeeds } from "./ControlPeekNeeds";
import { evidenceLabelParts } from "./evidenceType";
import { sectionCount, CONTROL_TAB_ICONS, CONTROL_TAB_LABELS, controlRecordHref, controlTabs, type ControlTab } from "./links";
import type { Control } from "./transport";
import type { PeekedControlState } from "./useControlRegister";
import { PeekNotFound } from "../ui/states";

function PeekEvidenceHealth({ control }: { control: Control }) {
  const { t } = useTranslation("controls-frameworks");
  const count = sectionCount(control, "evidence");
  const state = control.health?.state ?? control.freshness?.state;
  if (state === "never_provided" && count !== undefined && count > 0) {
    const label = t("itemsNotCurrent", { count, value: formatCount(count) });
    return <StatusMark form="plain" label={label} />;
  }
  return <ControlEvidenceState control={control} stacked />;
}

export default function ControlPeek({
  access,
  peek,
  tab,
  from,
  revision,
  originLabel,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  onClose,
  onEdit,
  onRequestEvidence,
}: {
  access: WorkspaceAccess;
  peek: Exclude<PeekedControlState, { kind: "closed" }>;
  tab?: ControlTab;
  from?: string;
  revision?: number;
  originLabel?: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onClose: () => void;
  onEdit?: (control: Control) => void;
  onRequestEvidence?: (control: Control) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const control = peek.kind === "ready" ? peek.control : undefined;

  const title = control
    ? control.title
    : peek.kind === "loading"
      ? t("loadingControl")
      : peek.kind === "error"
        ? t("couldNotLoadControl")
        : t("control");
  const externalCode = control?.externalCode?.trim();
  const mappedFrameworks = control?.frameworks ?? [];
  const subtitle = control
    ? (externalCode || (mappedFrameworks.length > 0 ? frameworkNames(mappedFrameworks).join(", ") : undefined))
    : undefined;
  const canEdit = control && !control.retirement ? changesControl(access, control) : false;
  const canRequest = canEdit;

  const menuItems = control ? [
    ...(canEdit && onEdit ? [{ label: t("editControl"), onClick: () => onEdit(control) }] : []),
    ...(canRequest && onRequestEvidence ? [{ label: t("requestEvidence"), onClick: () => onRequestEvidence(control) }] : []),
  ] : [];
  const headerMenu = control && menuItems.length > 0 ? (
    <MoreMenu
      label={t("actionsFor1", { value: control.title })}
      alignment="end"
      items={menuItems}
    />
  ) : undefined;

  const footer = control ? (
    <OriginScope origin={originLabel}>
      <Button
        label={t("openFullRecord")}
        variant="secondary"
        href={controlRecordHref(control.id, { tab, from, revision })}
      />
    </OriginScope>
  ) : undefined;

  const reviewDate = control ? nextReviewDate(control) : null;
  const facts = control ? [
    (
      <MetadataListItem key="owner" icon={<Icon icon="oc:factOwner" size="sm" color="secondary" />} label={t("owner")}>
        <MemberPerson person={control.owner} operator={control.ownerActive} />
      </MetadataListItem>
    ),
    ...(control.applicability === "excluded" && control.health?.state !== "excluded" ? [(
      <MetadataListItem key="applicability" label={t("applicability")}>
        {applicabilityLabel(control)}
      </MetadataListItem>
    )] : []),
    ...(control.health || control.freshness ? [(
      <MetadataListItem key="health" icon={<Icon icon="oc:factHealth" size="sm" color="secondary" />} label={t("evidenceHealth")}>
        <PeekEvidenceHealth control={control} />
      </MetadataListItem>
    )] : []),
    ...(reviewDate && !control.retirement ? [(
      <MetadataListItem key="next-review" icon={<Icon icon="oc:factDate" size="sm" color="secondary" />} label={t("nextReview")}>
        <NextReview control={control} showInterval />
      </MetadataListItem>
    )] : []),
    ...(control.latestCheck && !control.health ? [(
      <MetadataListItem key="latest-check" label={t("latestCheck")}>
        <InlineRow>
          <CheckResultBadge result={control.latestCheck.result} />
          <Text type="supporting" color="secondary">
            <DateText value={control.latestCheck.checkedAt} />
          </Text>
        </InlineRow>
      </MetadataListItem>
    )] : []),
    ...(control.evidenceCadence ? [(
      <MetadataListItem key="evidence-type" label={t("evidenceType")}>
        <InlineFacts tone="body" items={evidenceLabelParts(control)} />
      </MetadataListItem>
    )] : []),
  ].slice(0, 5) : [];

  return (
    <PeekPanel
      title={title}
      subtitle={subtitle}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={headerMenu}
      focusKey={focusKey}
      footer={footer}
    >
      {peek.kind === "loading" ? (
        <PeekSkeleton label={t("loadingControl")} />
      ) : peek.kind === "error" ? (
        <PageFailure
          kind="load"
          title={t("couldNotLoadTheControl")}
          onRetry={peek.onRetry}
        />
      ) : peek.kind === "invalid" || peek.kind === "unavailable" || !control ? (
        <PeekNotFound title={t("controlNotFound")} description={t("itMayNotExistInThisWorkspaceOr")} />
      ) : (
        <>
          <ContentStack>
            {peek.kind === "ready" && peek.refreshFailure && (
              <PageFailure
                kind="refresh"
                title={t("couldNotRefreshTheControl")}
                description={peek.refreshFailure.loadedAt ? undefined : t("showingTheLastLoadedControl")}
                loadedAt={peek.refreshFailure.loadedAt}
                isRetrying={peek.refreshFailure.isRetrying}
                onRetry={peek.refreshFailure.onRetry}
              />
            )}

            <Facts placement="peek">
              {facts}
            </Facts>
          </ContentStack>

          <ContentStack>
            <OriginScope origin={originLabel}>
              <ControlPeekNeeds access={access} control={control} recordHref={controlRecordHref(control.id, { from, revision })} />
            </OriginScope>
            <PeekBlock title={t("objective")}>
              <WrittenText>{control.objective}</WrittenText>
            </PeekBlock>

            <PeekBlock title={t("scope")}>
              <WrittenText>{control.scope}</WrittenText>
            </PeekBlock>

            {control.applicabilityRationale && (
              <PeekBlock title={t("applicabilityRationale")}>
                <WrittenText>{control.applicabilityRationale}</WrittenText>
              </PeekBlock>
            )}

            <OriginScope origin={originLabel}>
              <RecordSections
                label={t("controlSections")}
                sections={controlTabs(access).map((section) => ({
                  label: CONTROL_TAB_LABELS[section],
                  icon: CONTROL_TAB_ICONS[section],
                  href: controlRecordHref(control.id, { tab: section, from, revision }),
                  count: sectionCount(control, section),
                }))}
              />
            </OriginScope>
          </ContentStack>
        </>
      )}
    </PeekPanel>
  );
}
