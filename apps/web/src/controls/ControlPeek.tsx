import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineRow, PageFailure, Rows } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { FRESHNESS_LABELS } from "../ui/status/FreshnessText";
import { WrittenText } from "../ui/WrittenText";
import { changesControl } from "../workspace-session/capabilities";
import { applicabilityLabel, ControlEvidenceState, NextReview } from "./ControlFields";
import { evidenceLabel } from "./evidenceType";
import { CONTROL_TAB_LABELS, CONTROL_TABS, controlRecordHref, type ControlTab } from "./links";
import type { Control } from "./transport";
import type { PeekedControlState } from "./useControlRegister";

function countLabel(count: number, one: string, many: string): string {
  return count === 1 ? `1 ${one}` : `${count} ${many}`;
}

function liveSectionSummary(control: Control, tab: ControlTab): string {
  const counts = control.sectionCounts;
  switch (tab) {
    case "evidence": {
      const parts: string[] = [];
      if (counts) {
        if (counts.openEvidenceRequests > 0) {
          parts.push(countLabel(counts.openEvidenceRequests, "open request", "open requests"));
        }
        if (counts.evidenceItems > 0) {
          parts.push(countLabel(counts.evidenceItems, "item", "items"));
        }
      }
      if (parts.length > 0) return parts.join(" · ");
      return control.freshness ? FRESHNESS_LABELS[control.freshness.state] : "No evidence yet";
    }
    case "details": {
      const parts: string[] = [];
      if (counts) {
        parts.push(counts.reviews > 0 ? countLabel(counts.reviews, "review", "reviews") : "No reviews yet");
      }
      if (control.reviewIntervalMonths) {
        parts.push(
          control.reviewIntervalMonths === 1
            ? "Every month"
            : `Every ${control.reviewIntervalMonths} months`,
        );
      }
      return parts.length > 0 ? parts.join(" · ") : "Definition and schedule";
    }
    case "mappings": {
      if (!counts) {
        const frameworks = control.frameworks ?? [];
        return frameworks.length > 0 ? countLabel(frameworks.length, "framework", "frameworks") : "No mappings yet";
      }
      const parts: string[] = [];
      if (counts.frameworkRequirements > 0) {
        parts.push(countLabel(counts.frameworkRequirements, "requirement", "requirements"));
      }
      if (counts.policies > 0) parts.push(countLabel(counts.policies, "policy", "policies"));
      if (counts.scopeEntries > 0) parts.push(countLabel(counts.scopeEntries, "scope entry", "scope entries"));
      return parts.length > 0 ? parts.join(" · ") : "No mappings yet";
    }
    case "history":
      return countLabel(control.revision, "revision", "revisions");
    case "activity":
      return counts
        ? (counts.activityEvents > 0 ? countLabel(counts.activityEvents, "event", "events") : "No events yet")
        : "Control activity";
  }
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
  const narrow = useIsNarrow();
  const control = peek.kind === "ready" ? peek.control : undefined;

  const title = control
    ? control.title
    : peek.kind === "loading"
      ? "Loading control"
      : peek.kind === "error"
        ? "Could not load control"
        : "Control unavailable";
  const externalCode = control?.externalCode?.trim();
  const mappedFrameworks = control?.frameworks ?? [];
  const subtitle = control
    ? (externalCode || (mappedFrameworks.length > 0 ? mappedFrameworks.map((item) => item.name).join(" · ") : undefined))
    : undefined;
  const canEdit = control ? changesControl(access, control) : false;
  const canRequest = canEdit;
  const moveRequestToHeaderMenu = Boolean(narrow && control && canRequest && onRequestEvidence && canEdit && onEdit);

  const headerEndContent = moveRequestToHeaderMenu && control && onRequestEvidence ? (
    <MoreMenu
      label="More control actions"
      items={[{ label: "Request evidence", onClick: () => onRequestEvidence(control) }]}
    />
  ) : undefined;

  const footer = control ? (
    <>
      <OriginScope origin={originLabel}>
        <Button
          label="Open full record"
          variant="secondary"
          href={controlRecordHref(control.id, { tab, from, revision })}
        />
      </OriginScope>
      {!moveRequestToHeaderMenu && canRequest && onRequestEvidence && (
        <Button label="Request evidence" variant="secondary" onClick={() => onRequestEvidence(control)} />
      )}
      {canEdit && onEdit && (
        <Button label="Edit control" variant="primary" onClick={() => onEdit(control)} />
      )}
    </>
  ) : undefined;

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
      headerEndContent={headerEndContent}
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
          title="Not available in this workspace"
          description="It may not exist in this workspace, or you may not have access to it."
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
              <MetadataListItem label="Owner">
                <MemberPerson person={control.owner} operator={control.ownerActive} />
              </MetadataListItem>
              <MetadataListItem label="Evidence"><ControlEvidenceState control={control} /></MetadataListItem>
              <MetadataListItem label="Next review"><NextReview control={control} /></MetadataListItem>
              <MetadataListItem label="Latest check">
                {control.latestCheck ? (
                  <InlineRow>
                    <CheckResultBadge result={control.latestCheck.result} />
                    <Text type="supporting" color="secondary">
                      <DateText value={control.latestCheck.checkedAt} />
                    </Text>
                  </InlineRow>
                ) : (
                  <Text color="secondary">No check</Text>
                )}
              </MetadataListItem>
              <MetadataListItem label="Evidence type">{evidenceLabel(control)}</MetadataListItem>
              {control.applicability === "excluded" && (
                <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
              )}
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
          </ContentStack>

          <PeekBlock title="Record sections">
            <OriginScope origin={originLabel}>
              <Rows aria-label="Control sections">
                {CONTROL_TABS.map((sectionTab) => (
                  <ListItem
                    key={sectionTab}
                    label={
                      <Link href={controlRecordHref(control.id, { tab: sectionTab, from, revision })} hasUnderline>
                        {CONTROL_TAB_LABELS[sectionTab]}
                      </Link>
                    }
                    description={
                      <Text type="supporting" color="secondary">
                        {liveSectionSummary(control, sectionTab)}
                      </Text>
                    }
                  />
                ))}
              </Rows>
            </OriginScope>
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
