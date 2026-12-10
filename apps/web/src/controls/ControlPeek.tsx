import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { Actions, ContentStack, Facts, Rows } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { changesControl, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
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
  const canEdit = Boolean(control && onEdit && changesControl(access, control));
  const canRequest = Boolean(control && onRequestEvidence && meets(access, MANAGE_CONTROL_REQUIRES));

  const footer = control ? (
    <OriginScope origin={originLabel}>
      <Button
        label="Open full record"
        variant={onEdit ? "secondary" : "primary"}
        href={controlRecordHref(control.id, { from, revision })}
      />
      {canEdit && onEdit && (
        <Button label="Edit control" variant="primary" onClick={() => onEdit(control)} />
      )}
    </OriginScope>
  ) : undefined;

  return (
    <PeekPanel
      title={title}
      subtitle={subtitle}
      isOpen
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
        <Banner
          status="error"
          role="alert"
          title="Could not load the control."
          endContent={<Button label="Retry" variant="secondary" onClick={peek.onRetry} />}
        />
      ) : peek.kind === "invalid" || peek.kind === "unavailable" || !control ? (
        <Banner status="warning" role="alert" title="Control unavailable." />
      ) : (
        <>
          <ContentStack>
            {canRequest && onRequestEvidence && (
              <Actions>
                <Button label="Request evidence" variant="secondary" onClick={() => onRequestEvidence(control)} />
              </Actions>
            )}

            <Facts placement="peek">
              <MetadataListItem label="Owner">
                <MemberPerson person={control.owner} operator={control.ownerActive} />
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
