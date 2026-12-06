import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { WrittenText } from "../ui/WrittenText";
import { changesControl, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { applicabilityLabel, ControlEvidenceState, NextReview } from "./ControlFields";
import { evidenceLabel } from "./evidenceType";
import { CONTROL_TAB_LABELS, CONTROL_TABS, controlRecordHref, type ControlTab } from "./links";
import type { Control } from "./transport";
import type { PeekedControlState } from "./useControlRegister";

const NARROW_QUERY = "(width < 40rem)";

const TAB_SUMMARIES: Record<ControlTab, string> = {
  evidence: "Evidence items, periods, linked checks, requests and manual records",
  details: "Definition, automated test and periodic reviews",
  mappings: "Framework requirements, policies and program scope",
  history: "Saved revisions and what changed in each",
  activity: "Recorded workspace activity for this control",
};

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

function PeekSkeleton() {
  return (
    <VStack gap={4} role="status" aria-busy="true" aria-label="Loading control">
      <VStack gap={2}>
        {[0, 1, 2, 3].map((item) => <Skeleton key={item} width="100%" height="var(--spacing-6)" />)}
      </VStack>
      <Skeleton width="100%" height="var(--spacing-12)" />
      <Divider />
      <VStack gap={2}>
        {[0, 1, 2, 3, 4].map((item) => <Skeleton key={item} width="100%" height="var(--spacing-8)" />)}
      </VStack>
    </VStack>
  );
}

/**
 * Side panel preview for a control opened from the Controls register (`peek=control:<id>`).
 * Shows key facts, objective/scope, one link per record tab, `Open full record`, and actions.
 * Composed from `InfoDrawer` while the shared `RecordPeek` wrapper is not yet in `src/ui`.
 */
export default function ControlPeek({
  access,
  peek,
  from,
  previousControl,
  nextControl,
  onClose,
  onStep,
  onEdit,
  onRequestEvidence,
}: {
  access: WorkspaceAccess;
  peek: Exclude<PeekedControlState, { kind: "closed" }>;
  from?: string;
  previousControl?: { id: string; title: string };
  nextControl?: { id: string; title: string };
  onClose: () => void;
  onStep: (controlId: string) => void;
  onEdit: (control: Control) => void;
  onRequestEvidence: (control: Control) => void;
}) {
  const narrow = useMediaQuery(NARROW_QUERY);
  const control = peek.kind === "ready" ? peek.control : undefined;

  useEffect(() => {
    if (!control || (!previousControl && !nextControl)) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey || isEditableTarget(event.target)) return;
      if ((event.key === "j" || event.key === "J") && nextControl) {
        event.preventDefault();
        onStep(nextControl.id);
      } else if ((event.key === "k" || event.key === "K") && previousControl) {
        event.preventDefault();
        onStep(previousControl.id);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [control, previousControl, nextControl, onStep]);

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
  const canRequest = control ? meets(access, MANAGE_CONTROL_REQUIRES) : false;
  const hasNav = Boolean(previousControl || nextControl);
  const hasTopActions = canRequest || hasNav;

  const footer = control ? (
    <>
      <Button label="Open full record" variant="secondary" href={controlRecordHref(control.id, { from })} />
      {canEdit && (
        <Button label="Edit control" variant="primary" onClick={() => onEdit(control)} />
      )}
    </>
  ) : undefined;

  return (
    <InfoDrawer title={title} subtitle={subtitle} isOpen onClose={onClose} footer={footer}>
      {peek.kind === "loading" ? (
        <PeekSkeleton />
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
        <VStack gap={4}>
          {hasTopActions && (
            <>
              <HStack gap={2} justify={canRequest ? "between" : "end"} vAlign="center" wrap="wrap">
                {canRequest && (
                  <Button label="Request evidence" variant="secondary" onClick={() => onRequestEvidence(control)} />
                )}
                {hasNav && (
                  <HStack gap={2} vAlign="center">
                    <Button
                      label="Previous"
                      variant="ghost"
                      isDisabled={!previousControl}
                      onClick={() => { if (previousControl) onStep(previousControl.id); }}
                    />
                    <Button
                      label="Next"
                      variant="ghost"
                      isDisabled={!nextControl}
                      onClick={() => { if (nextControl) onStep(nextControl.id); }}
                    />
                  </HStack>
                )}
              </HStack>
              <Divider />
            </>
          )}
          <MetadataList label={narrow ? { position: "top" } : undefined}>
            <MetadataListItem label="Owner">
              <MemberPerson person={control.owner} operator={control.ownerActive} />
            </MetadataListItem>
            <MetadataListItem label="Applicability">{applicabilityLabel(control)}</MetadataListItem>
            <MetadataListItem label="Next review"><NextReview control={control} /></MetadataListItem>
            <MetadataListItem label="Evidence"><ControlEvidenceState control={control} /></MetadataListItem>
            <MetadataListItem label="Evidence type">{evidenceLabel(control)}</MetadataListItem>
          </MetadataList>
          <Divider />
          <VStack gap={3}>
            <VStack gap={1}>
              <Heading level={3} accessibilityLevel={2}>Objective</Heading>
              <WrittenText>{control.objective}</WrittenText>
            </VStack>
            <VStack gap={1}>
              <Heading level={3} accessibilityLevel={2}>Scope</Heading>
              <WrittenText>{control.scope}</WrittenText>
            </VStack>
            {control.applicabilityRationale && (
              <VStack gap={1}>
                <Heading level={3} accessibilityLevel={2}>Applicability rationale</Heading>
                <WrittenText>{control.applicabilityRationale}</WrittenText>
              </VStack>
            )}
          </VStack>
          <Divider />
          <VStack gap={2}>
            <Heading level={3} accessibilityLevel={2}>Record sections</Heading>
            <List aria-label="Control sections" hasDividers edge="flush">
              {CONTROL_TABS.map((tab) => (
                <ListItem
                  key={tab}
                  label={
                    <Link href={controlRecordHref(control.id, { tab, from })} hasUnderline>
                      {CONTROL_TAB_LABELS[tab]}
                    </Link>
                  }
                  description={<Text type="supporting" color="secondary">{TAB_SUMMARIES[tab]}</Text>}
                />
              ))}
            </List>
          </VStack>
        </VStack>
      )}
    </InfoDrawer>
  );
}
