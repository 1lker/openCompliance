import { frameworkNames } from "../framework-packs/frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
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
import { evidenceLabelParts } from "./evidenceType";
import { CONTROL_TAB_LABELS, CONTROL_TABS, controlRecordHref, type ControlTab } from "./links";
import type { Control } from "./transport";
import type { PeekedControlState } from "./useControlRegister";

/** What a record tab holds, from the control's live section counts; tabs without a count show none. */
function sectionCount(control: Control, tab: ControlTab): number | undefined {
  const counts = control.sectionCounts;
  if (!counts) return undefined;
  if (tab === "evidence") return counts.evidenceItems;
  if (tab === "mappings") return counts.frameworkRequirements + counts.policies + counts.scopeEntries;
  if (tab === "activity") return counts.activityEvents;
  return undefined;
}

function PeekEvidenceHealth({ control }: { control: Control }) {
  const count = sectionCount(control, "evidence");
  const state = control.health?.state ?? control.freshness?.state;
  if (state === "never_provided" && count !== undefined && count > 0) {
    const label = count === 1 ? "1 item, not current" : `${count} items, none current`;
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
  const control = peek.kind === "ready" ? peek.control : undefined;

  const title = control
    ? control.title
    : peek.kind === "loading"
      ? "Loading control"
      : peek.kind === "error"
        ? "Could not load control"
        : "Control";
  const externalCode = control?.externalCode?.trim();
  const mappedFrameworks = control?.frameworks ?? [];
  const subtitle = control
    ? (externalCode || (mappedFrameworks.length > 0 ? frameworkNames(mappedFrameworks).join(", ") : undefined))
    : undefined;
  const canEdit = control && !control.retirement ? changesControl(access, control) : false;
  const canRequest = canEdit;

  const menuItems = control ? [
    ...(canEdit && onEdit ? [{ label: "Edit control", onClick: () => onEdit(control) }] : []),
    ...(canRequest && onRequestEvidence ? [{ label: "Request evidence", onClick: () => onRequestEvidence(control) }] : []),
  ] : [];
  const headerMenu = control && menuItems.length > 0 ? (
    <MoreMenu
      label={`Actions for ${control.title}`}
      alignment="end"
      items={menuItems}
    />
  ) : undefined;

  const footer = control ? (
    <OriginScope origin={originLabel}>
      <Button
        label="Open full record"
        variant="secondary"
        href={controlRecordHref(control.id, { tab, from, revision })}
      />
    </OriginScope>
  ) : undefined;

  const reviewDate = control ? nextReviewDate(control) : null;
  const facts = control ? [
    (
      <MetadataListItem key="owner" label="Owner">
        <MemberPerson person={control.owner} operator={control.ownerActive} />
      </MetadataListItem>
    ),
    ...(control.applicability === "excluded" && control.health?.state !== "excluded" ? [(
      <MetadataListItem key="applicability" label="Applicability">
        {applicabilityLabel(control)}
      </MetadataListItem>
    )] : []),
    ...(control.health || control.freshness ? [(
      <MetadataListItem key="health" label="Evidence health">
        <PeekEvidenceHealth control={control} />
      </MetadataListItem>
    )] : []),
    ...(reviewDate && !control.retirement ? [(
      <MetadataListItem key="next-review" label="Next review">
        <NextReview control={control} showInterval />
      </MetadataListItem>
    )] : []),
    ...(control.latestCheck && !control.health ? [(
      <MetadataListItem key="latest-check" label="Latest check">
        <InlineRow>
          <CheckResultBadge result={control.latestCheck.result} />
          <Text type="supporting" color="secondary">
            <DateText value={control.latestCheck.checkedAt} />
          </Text>
        </InlineRow>
      </MetadataListItem>
    )] : []),
    ...(control.evidenceCadence ? [(
      <MetadataListItem key="evidence-type" label="Evidence type">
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
        <PeekSkeleton label="Loading control" />
      ) : peek.kind === "error" ? (
        <PageFailure
          kind="load"
          title="Could not load the control."
          onRetry={peek.onRetry}
        />
      ) : peek.kind === "invalid" || peek.kind === "unavailable" || !control ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Control not found"
          description="It may not exist in this workspace, or it may not be shared with you."
        />
      ) : (
        <>
          <ContentStack>
            {peek.kind === "ready" && peek.refreshFailure && (
              <PageFailure
                kind="refresh"
                title="Could not refresh the control."
                description={peek.refreshFailure.loadedAt ? undefined : "Showing the last loaded control."}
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
            <PeekBlock title="Objective">
              <WrittenText>{control.objective}</WrittenText>
            </PeekBlock>

            <PeekBlock title="Scope">
              <WrittenText>{control.scope}</WrittenText>
            </PeekBlock>

            {control.applicabilityRationale && (
              <PeekBlock title="Applicability rationale">
                <WrittenText>{control.applicabilityRationale}</WrittenText>
              </PeekBlock>
            )}

            <OriginScope origin={originLabel}>
              <RecordSections
                label="Control sections"
                sections={CONTROL_TABS.map((section) => ({
                  label: CONTROL_TAB_LABELS[section],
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
