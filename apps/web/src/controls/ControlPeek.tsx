import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, Facts, PageFailure, Rows, TightStack } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { changesControl } from "../workspace-session/capabilities";
import { applicabilityLabel, ControlEvidenceState, ControlLatestCheck, NextReview } from "./ControlFields";
import { controlNextAction, disconnectedSourceNotice } from "./ControlHealthMark";
import { evidenceLabel } from "./evidenceType";
import { CONTROL_TAB_LABELS, CONTROL_TABS, controlRecordHref, type ControlTab } from "./links";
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
    ? (externalCode ? `${externalCode} · Revision ${control.revision}` : `Revision ${control.revision}`)
    : undefined;
  const canEdit = control && !control.retirement ? changesControl(access, control) : false;
  const canRequest = canEdit;
  const nextAction = control && canEdit ? controlNextAction(control, access) : null;
  const sourceNotice = control && !control.retirement ? disconnectedSourceNotice(control.health, access) : null;
  const primaryIsReview = nextAction?.kind === "review";
  const primaryIsConnect = nextAction?.kind === "connect";
  const primaryIsRequest = nextAction?.kind === "evidence" && canRequest && Boolean(onRequestEvidence);

  const footer = control ? (
    <>
      <OriginScope origin={originLabel}>
        <Button
          label="Open full record"
          variant="secondary"
          href={controlRecordHref(control.id, { tab, from, revision })}
        />
      </OriginScope>
      {canRequest && onRequestEvidence && !primaryIsRequest && (
        <Button label="Request evidence" variant="secondary" onClick={() => onRequestEvidence(control)} />
      )}
      {canEdit && onEdit && (primaryIsReview || primaryIsConnect || primaryIsRequest) && (
        <Button label="Edit control" variant="secondary" onClick={() => onEdit(control)} />
      )}
      {primaryIsReview ? (
        <OriginScope origin={originLabel}>
          <Button
            label="Record review"
            variant="primary"
            href={controlRecordHref(control.id, { tab: "details", from, revision })}
          />
        </OriginScope>
      ) : primaryIsConnect && nextAction ? (
        <Button label={nextAction.label} variant="primary" href={nextAction.href} />
      ) : primaryIsRequest && onRequestEvidence ? (
        <Button label="Request evidence" variant="primary" onClick={() => onRequestEvidence(control)} />
      ) : canEdit && onEdit ? (
        <Button label="Edit control" variant="primary" onClick={() => onEdit(control)} />
      ) : null}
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
                <MemberPerson person={control.owner} operator={control.ownerActive} />
              </MetadataListItem>
              {control.applicability === "excluded" && (
                <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
              )}
              <MetadataListItem label="Health">
                <TightStack>
                  <ControlEvidenceState control={control} stacked />
                  {sourceNotice && control.health?.state !== "source_disconnected" && (
                    <Text type="supporting" color="secondary">
                      {sourceNotice.title}
                      {sourceNotice.actionHref && (
                        <>{" "}<Link href={sourceNotice.actionHref} type="inherit" color="primary">Open connection</Link></>
                      )}
                    </Text>
                  )}
                  {sourceNotice && control.health?.state === "source_disconnected" && sourceNotice.actionHref && (
                    <Link href={sourceNotice.actionHref} type="supporting" color="primary">Open connection</Link>
                  )}
                </TightStack>
              </MetadataListItem>
              {control.health?.latestCheckResult && (
                <MetadataListItem label="Latest check"><ControlLatestCheck control={control} stacked /></MetadataListItem>
              )}
              {!control.retirement && (
                <MetadataListItem label="Next review"><NextReview control={control} showInterval /></MetadataListItem>
              )}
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
                    href={controlRecordHref(control.id, { tab, from, revision })}
                    label={CONTROL_TAB_LABELS[tab]}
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
