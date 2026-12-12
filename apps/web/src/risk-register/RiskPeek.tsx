import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts, MachineText, PageFailure, Rows, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { riskRecordHref, type RiskTab } from "./route";
import { formatRatingPair, riskAcceptanceSummary, RiskStatusCell, RiskTreatmentCell } from "./riskStatus";
import type { Risk } from "./transport";

export type RiskPeekStatus = "loading" | "ready" | "missing" | "error";

/**
 * Heavy-record side peek for a risk (DESIGN.md 1.2 & 1.3): summary facts, statement, closure details,
 * treatment plan, scope entries (by name, no raw IDs), one link per record tab, and footer actions.
 */
export default function RiskPeek({
  risk,
  status,
  isOpen,
  disabled,
  canManage,
  canReadHistory,
  searchQuery,
  focusKey,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onRetry,
  onReassess,
  onCloseRisk,
  onReopenRisk,
}: {
  risk: Risk | undefined;
  status: RiskPeekStatus;
  isOpen: boolean;
  disabled: boolean;
  canManage: boolean;
  canReadHistory: boolean;
  searchQuery?: string;
  focusKey?: string | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onRetry: () => void;
  onReassess: (risk: Risk) => void;
  onCloseRisk?: (risk: Risk) => void;
  onReopenRisk?: (risk: Risk) => void;
}) {
  const inherentRating = risk ? formatRatingPair(risk.likelihood, risk.impact) : null;
  const residualRating = risk ? formatRatingPair(risk.residualLikelihood, risk.residualImpact) : null;
  const annexACodes = risk?.annexACodes ?? [];
  const acceptanceSummary = risk ? riskAcceptanceSummary(risk) : undefined;
  const isClosed = Boolean(risk?.closure);
  const sections: { tab: RiskTab; label: string; meta?: string }[] = risk ? [
    { tab: "controls", label: "Treatment controls" },
    { tab: "exceptions", label: "Exceptions", meta: String(risk.exceptions.length) },
    { tab: "acceptance", label: "Acceptance", meta: acceptanceSummary },
    { tab: "details", label: "Details", meta: `${risk.scopeEntries.length} scope ${risk.scopeEntries.length === 1 ? "entry" : "entries"}` },
    ...(canReadHistory ? [{ tab: "history" as const, label: "History", meta: `Revision ${risk.revision}` }] : []),
  ] : [];

  const headerMenu = risk && canManage && ((!isClosed && onCloseRisk) || (isClosed && onReopenRisk)) ? (
    <MoreMenu
      label="More risk actions"
      alignment="end"
      isDisabled={disabled}
      items={isClosed
        ? [{ label: "Reopen risk", onClick: () => onReopenRisk?.(risk) }]
        : [{ label: "Close risk", variant: "destructive", onClick: () => onCloseRisk?.(risk) }]}
    />
  ) : undefined;

  return (
    <PeekPanel
      title={risk ? risk.title : "Risk"}
      subtitle={risk ? `Risk · Revision ${risk.revision}` : undefined}
      isOpen={isOpen}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={headerMenu}
      focusKey={focusKey}
      footer={risk ? (
        <>
          <Button label="Open full record" variant="secondary" href={riskRecordHref(risk.id, undefined, searchQuery)} />
          {canManage && !isClosed && (
            <Button id={`peek-reassess-${risk.id}`} label="Reassess risk" variant="primary" isDisabled={disabled} onClick={() => onReassess(risk)} />
          )}
          {canManage && isClosed && onReopenRisk && (
            <Button id={`peek-reopen-${risk.id}`} label="Reopen risk" variant="primary" isDisabled={disabled} onClick={() => onReopenRisk(risk)} />
          )}
        </>
      ) : undefined}
    >
      {!risk ? (
        status === "missing" ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="Risk not found"
            description="It may not exist in this workspace."
          />
        ) : status === "error" ? (
          <PageFailure
            kind="load"
            title="Could not load this risk."
            onRetry={onRetry}
          />
        ) : (
          <PeekSkeleton label="Loading risk" />
        )
      ) : (
        <>
          <ContentStack>
            <RiskStatusCell risk={risk} />
            <Facts placement="peek">
              <MetadataListItem label="Owner">
                <MemberPerson person={risk.owner} operator={risk.ownerActive} inline />
              </MetadataListItem>
              <MetadataListItem label="Inherent rating">
                <Text color={inherentRating ? "primary" : "secondary"}>
                  {inherentRating ?? "Not assessed"}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Residual rating">
                <Text color={residualRating ? "primary" : "secondary"}>
                  {residualRating ?? "Not assessed"}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Treatment">
                <RiskTreatmentCell risk={risk} />
              </MetadataListItem>
              <MetadataListItem label="Updated">
                <DateText value={risk.revisedAt} withTime />
              </MetadataListItem>
            </Facts>
            <WrittenText as="p">{risk.riskStatement}</WrittenText>
          </ContentStack>
          {risk.closure && (
            <PeekBlock title="Closure">
              <ContentStack>
                <Facts placement="peek">
                  <MetadataListItem label="Closed by">
                    <TightStack>
                      <MemberPerson person={risk.closure.closedBy} inline />
                      <Text type="supporting" color="secondary">
                        <DateText value={risk.closure.closedAt} withTime />
                      </Text>
                    </TightStack>
                  </MetadataListItem>
                </Facts>
                <WrittenText as="p">{risk.closure.reason}</WrittenText>
              </ContentStack>
            </PeekBlock>
          )}
          {risk.treatment && (
            <PeekBlock title="Treatment plan">
              <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
            </PeekBlock>
          )}
          {annexACodes.length > 0 && (
            <PeekBlock title="ISO 27001 Annex A references">
              <InlineFacts
                tone="body"
                items={annexACodes.map((code) => <MachineText key={code} as="span">{code}</MachineText>)}
              />
            </PeekBlock>
          )}
          {risk.scopeEntries.length > 0 && (
            <PeekBlock title="Scope entries">
              <Rows aria-label="Scope entries">
                {risk.scopeEntries.map((entry) => (
                  <ListItem key={entry.id} label={entry.name} description={scopeKinds[entry.kind]} />
                ))}
              </Rows>
            </PeekBlock>
          )}
          <PeekBlock title="Record sections">
            <Rows aria-label="Risk sections">
              {sections.map((section) => (
                <ListItem
                  key={section.tab}
                  label={<Link href={riskRecordHref(risk.id, section.tab, searchQuery)} hasUnderline>{section.label}</Link>}
                  endContent={section.meta ? <Text type="supporting" color="secondary" hasTabularNumbers>{section.meta}</Text> : undefined}
                />
              ))}
            </Rows>
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
