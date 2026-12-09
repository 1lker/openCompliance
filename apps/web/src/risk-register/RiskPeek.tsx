import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts, MachineText, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { riskRecordHref, type RiskTab } from "./route";
import { formatRatingPair, riskAcceptanceSummary, RiskStatusCell } from "./riskStatus";
import { treatmentStrategies, type Risk } from "./transport";

export type RiskPeekStatus = "loading" | "ready" | "missing" | "error";

/**
 * Heavy-record side peek for a risk (DESIGN.md 1.2 & 1.3): summary facts, statement, treatment plan,
 * scope entries (by name, no raw IDs), one link per record tab, and footer with Open full record + Reassess risk.
 */
export default function RiskPeek({
  risk,
  status,
  isOpen,
  disabled,
  canManage,
  canReadHistory,
  focusKey,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onRetry,
  onReassess,
}: {
  risk: Risk | undefined;
  status: RiskPeekStatus;
  isOpen: boolean;
  disabled: boolean;
  canManage: boolean;
  canReadHistory: boolean;
  focusKey?: string | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onRetry: () => void;
  onReassess: (risk: Risk) => void;
}) {
  const inherentRating = risk ? formatRatingPair(risk.likelihood, risk.impact) : null;
  const residualRating = risk ? formatRatingPair(risk.residualLikelihood, risk.residualImpact) : null;
  const annexACodes = risk?.annexACodes ?? [];
  const acceptanceSummary = risk ? riskAcceptanceSummary(risk) : undefined;
  const sections: { tab: RiskTab; label: string; meta?: string }[] = risk ? [
    { tab: "controls", label: "Treatment controls" },
    { tab: "exceptions", label: "Exceptions", meta: String(risk.exceptions.length) },
    { tab: "acceptance", label: "Acceptance", meta: acceptanceSummary },
    { tab: "details", label: "Details", meta: `${risk.scopeEntries.length} scope ${risk.scopeEntries.length === 1 ? "entry" : "entries"}` },
    ...(canReadHistory ? [{ tab: "history" as const, label: "History", meta: `Revision ${risk.revision}` }] : []),
  ] : [];

  return (
    <PeekPanel
      title={risk ? risk.title : "Risk"}
      subtitle={risk ? `Risk · Revision ${risk.revision}` : undefined}
      isOpen={isOpen}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={risk ? (
        <>
          <Button label="Open full record" variant={canManage ? "secondary" : "primary"} href={riskRecordHref(risk.id)} />
          {canManage && (
            <Button id={`peek-reassess-${risk.id}`} label="Reassess risk" variant="primary" isDisabled={disabled} onClick={() => onReassess(risk)} />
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
          <Banner
            status="error"
            role="alert"
            title="Could not load this risk."
            endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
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
                <Text color={risk.treatment ? "primary" : "secondary"}>
                  {risk.treatment ? treatmentStrategies[risk.treatment.strategy] : "None"}
                </Text>
              </MetadataListItem>
              <MetadataListItem label="Updated">
                <DateText value={risk.revisedAt} withTime />
              </MetadataListItem>
            </Facts>
            <WrittenText as="p">{risk.riskStatement}</WrittenText>
          </ContentStack>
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
                  label={<Link href={riskRecordHref(risk.id, section.tab)} hasUnderline>{section.label}</Link>}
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
