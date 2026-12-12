import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, Facts, InlineFacts, PageFailure } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { changesControl } from "../workspace-session/capabilities";
import { applicabilityLabel, ControlEvidenceState, ControlLatestCheck, NextReview } from "./ControlFields";
import { evidenceLabelParts } from "./evidenceType";
import { controlRecordHref, type ControlTab } from "./links";
import type { Control } from "./transport";
import type { PeekedControlState } from "./useControlRegister";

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
        : "Control unavailable";
  const externalCode = control?.externalCode?.trim();
  const subtitle = control
    ? (externalCode ? <InlineFacts items={[externalCode, `Revision ${control.revision}`]} /> : `Revision ${control.revision}`)
    : undefined;
  const canEdit = control && !control.retirement ? changesControl(access, control) : false;
  const menuItems = control && canEdit ? [
    ...(onEdit ? [{ label: "Edit control", onClick: () => onEdit(control) }] : []),
    ...(onRequestEvidence ? [{ label: "Request evidence", onClick: () => onRequestEvidence(control) }] : []),
  ] : [];
  const headerEndContent = menuItems.length >= 2 ? (
    <MoreMenu label="More control actions" alignment="end" items={menuItems} />
  ) : menuItems.length === 1 ? (
    <Button label={menuItems[0]!.label} variant="ghost" onClick={menuItems[0]!.onClick} />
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
        <PageFailure
          kind="denied"
          title="Control unavailable."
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
              {control.applicability === "excluded" && control.health?.state !== "excluded" && (
                <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
              )}
              <MetadataListItem label="Health">
                <ControlEvidenceState control={control} stacked />
              </MetadataListItem>
              {control.health?.latestCheckResult && (
                <MetadataListItem label="Latest check"><ControlLatestCheck control={control} stacked /></MetadataListItem>
              )}
              {!control.retirement && (
                <MetadataListItem label="Next review"><NextReview control={control} showInterval /></MetadataListItem>
              )}
              <MetadataListItem label="Evidence type">
                <InlineFacts tone="body" items={evidenceLabelParts(control)} />
              </MetadataListItem>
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
        </>
      )}
    </PeekPanel>
  );
}
