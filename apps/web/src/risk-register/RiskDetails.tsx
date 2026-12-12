import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { iso27001Href } from "../iso27001-isms/route";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import { formatRatingPair, treatmentActivitySummary } from "./riskStatus";
import { treatmentStrategies, type Risk } from "./transport";

/**
 * The Details tab of a risk record page: full risk statement, treatment plan rationale,
 * linked scope entries by name (no raw IDs), and record authorship metadata.
 */
export default function RiskDetails({ access, risk }: { access: WorkspaceAccess; risk: Risk }) {
  const canManage = reachesSection(access, "manageRisks") && !risk.closure;
  const canOpenSoa = !lacksViewCapability(access, "iso27001-isms");
  const inherentRating = formatRatingPair(risk.likelihood, risk.impact);
  const residualRating = formatRatingPair(risk.residualLikelihood, risk.residualImpact);
  const annexACodes = risk.annexACodes ?? [];
  const treatmentActivity = treatmentActivitySummary(risk);

  return (
    <>
      {risk.closure && (
        <Region title="Closure">
          <ContentStack>
            <Facts placement="page">
              <MetadataListItem label="Closed by">
                <TightStack>
                  <MemberPerson person={risk.closure.closedBy} inline />
                  <Text type="supporting" color="secondary">
                    <DateText value={risk.closure.closedAt} withTime />
                  </Text>
                </TightStack>
              </MetadataListItem>
            </Facts>
            <TightStack>
              <Text type="label">Closure reason</Text>
              <WrittenText as="p">{risk.closure.reason}</WrittenText>
            </TightStack>
          </ContentStack>
        </Region>
      )}
      <Region title="Risk statement">
        <WrittenText as="p">{risk.riskStatement}</WrittenText>
      </Region>
      <Region title="Risk ratings">
        <Facts placement="page">
          <MetadataListItem label="Inherent rating">
            <Text color={inherentRating ? "primary" : "secondary"}>{inherentRating ?? "Not assessed"}</Text>
          </MetadataListItem>
          <MetadataListItem label="Residual rating">
            <Text color={residualRating ? "primary" : "secondary"}>{residualRating ?? "Not assessed"}</Text>
          </MetadataListItem>
        </Facts>
      </Region>
      {(annexACodes.length > 0 || canManage) && (
        <Region
          title="ISO 27001 Annex A references"
          mark={{ kind: "framework", id: "iso-iec-27001" }}
          meta={annexACodes.length > 0 ? String(annexACodes.length) : undefined}
          actions={annexACodes.length > 0 && canOpenSoa ? (
            <Link href={iso27001Href({ section: "soa" })} hasUnderline>
              Open Statement of Applicability
            </Link>
          ) : undefined}
        >
          {annexACodes.length > 0 ? (
            <InlineFacts
              tone="body"
              items={annexACodes.map((code) => <MachineText key={code} as="span">{code}</MachineText>)}
            />
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No Annex A references linked"
              description="Reassess this risk to associate ISO/IEC 27001:2022 Annex A control identifiers."
            />
          )}
        </Region>
      )}
      {(Boolean(risk.treatment) || canManage) && (
        <Region title="Treatment plan" meta={risk.treatment ? treatmentStrategies[risk.treatment.strategy] : undefined}>
          {risk.treatment ? (
            <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title={treatmentActivity ? "Treatment strategy not set" : "No treatment plan yet"}
              description={treatmentActivity
                ? "Treatment controls or plan items are recorded on this risk. Reassess this risk to record a treatment strategy and rationale."
                : "Reassess this risk to record a treatment strategy and rationale."}
            />
          )}
        </Region>
      )}
      {(risk.scopeEntries.length > 0 || canManage) && (
        <Region title="Scope entries" meta={risk.scopeEntries.length > 0 ? String(risk.scopeEntries.length) : undefined}>
          {risk.scopeEntries.length > 0 ? (
            <Rows aria-label="Scope entries">
              {risk.scopeEntries.map((entry) => (
                <ListItem key={entry.id} label={entry.name} description={scopeKinds[entry.kind]} />
              ))}
            </Rows>
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No scope entries linked"
              description="Reassess this risk to link systems, entities or environments in scope."
            />
          )}
        </Region>
      )}
      <Region title="Record details">
        <Facts placement="page">
          <MetadataListItem label="Revision">
            <Text hasTabularNumbers>Revision {risk.revision}</Text>
          </MetadataListItem>
          <MetadataListItem label="Recorded by">
            <TightStack>
              <MemberPerson person={risk.createdBy} inline />
              <Text type="supporting" color="secondary"><DateText value={risk.createdAt} withTime /></Text>
            </TightStack>
          </MetadataListItem>
          {risk.revision > 1 && (
            <MetadataListItem label="Last reassessed by">
              <TightStack>
                <MemberPerson person={risk.revisedBy} inline />
                <Text type="supporting" color="secondary"><DateText value={risk.revisedAt} withTime /></Text>
              </TightStack>
            </MetadataListItem>
          )}
        </Facts>
      </Region>
    </>
  );
}
