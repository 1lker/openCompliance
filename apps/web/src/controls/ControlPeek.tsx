import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, Facts, PageFailure, Rows } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { OwnerField } from "../ui/people/OwnerField";
import { useControlOwnerSave } from "../ui/people/ownerSaves";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { changesControl, reachesSection } from "../workspace-session/capabilities";
import { applicabilityLabel, ControlEvidenceState, NextReview } from "./ControlFields";
import { evidenceLabel } from "./evidenceType";
import { CONTROL_TAB_LABELS, CONTROL_TABS, controlRecordHref, type ControlTab } from "./links";
import type { Control } from "./transport";
import type { PeekedControlState } from "./useControlRegister";

const TAB_SUMMARIES: Record<ControlTab, string> = {
  evidence: "Evidence items, periods, linked checks, requests and manual records",
  details: "Definition, automated test and periodic reviews",
  mappings: "Framework requirements, policies and program scope",
  history: "Saved revisions and what changed in each",
  activity: "Recorded workspace activity for this control",
};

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
    ? (externalCode ? `${externalCode} · Revision ${control.revision}` : `Revision ${control.revision}`)
    : undefined;
  const canEdit = control ? changesControl(access, control) : false;
  // Reassigning a control's owner is the program manager's step, as in the register's bulk "Reassign owner".
  const canReassign = canEdit && reachesSection(access, "reassignControlOwners");
  const saveOwner = useControlOwnerSave(access);
  const canRequest = canEdit;

  const footer = control ? (
    <>
      <OriginScope origin={originLabel}>
        <Button
          label="Open full record"
          variant="secondary"
          href={controlRecordHref(control.id, { tab, from, revision })}
        />
      </OriginScope>
      {canRequest && onRequestEvidence && (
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
                {control.owner ? (
                  <OwnerField
                    access={access}
                    owner={control.owner}
                    operator={control.ownerActive}
                    canChange={canReassign}
                    onSave={(memberId) => saveOwner(control.id, memberId)}
                  />
                ) : (
                  <MemberPerson person={control.owner} operator={control.ownerActive} />
                )}
              </MetadataListItem>
              <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
              <MetadataListItem label="Next review"><NextReview control={control} /></MetadataListItem>
              <MetadataListItem label="Evidence"><ControlEvidenceState control={control} /></MetadataListItem>
              <MetadataListItem label="Evidence type">{evidenceLabel(control)}</MetadataListItem>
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
                {CONTROL_TABS.map((tab) => (
                  <ListItem
                    key={tab}
                    label={
                      <Link href={controlRecordHref(control.id, { tab, from, revision })} hasUnderline>
                        {CONTROL_TAB_LABELS[tab]}
                      </Link>
                    }
                    description={<Text type="supporting" color="secondary">{TAB_SUMMARIES[tab]}</Text>}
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
