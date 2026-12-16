import { useTranslation } from "react-i18next";
import { Scenarios } from "./Scenarios";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { iso27001Href } from "../iso27001-isms/route";
import { MemberPerson } from "../people/useMemberPeople";
import { scopeKinds } from "../program-scope/transport";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, Facts, InlineFacts, Region, RequirementCode, Rows, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import { treatmentActivitySummary } from "./riskStatus";
import type { Risk } from "./transport";
import { useIso27001Active } from "./useIso27001Active";

/**
 * The Details tab of a risk record page, in the order a reviewer reads it: the treatment plan's rationale, the scope
 * entries it covers by name (no raw IDs), the Annex A references, then who recorded and last reassessed it. The statement and the
 * ratings are in the page description and the facts strip above the tabs.
 */
export default function RiskDetails({ access, risk }: { access: WorkspaceAccess; risk: Risk }) {
  const { t } = useTranslation();
  const canManage = reachesSection(access, "manageRisks") && !risk.closure;
  const canOpenSoa = !lacksViewCapability(access, "iso27001-isms");
  const annexACodes = risk.annexACodes ?? [];
  // Annex A only matters where ISO 27001 is active; codes already recorded still show.
  const isoActive = useIso27001Active(access);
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
              <Text color="secondary">Closure reason</Text>
              <WrittenText as="p">{risk.closure.reason}</WrittenText>
            </TightStack>
          </ContentStack>
        </Region>
      )}
      {risk.scenarios.length > 0 && (
        <Region title={t("riskHistory.scenarios")} meta={String(risk.scenarios.length)}>
          <Scenarios scenarios={risk.scenarios} />
        </Region>
      )}

      {(Boolean(risk.treatment) || canManage) && (
        <Region title="Treatment plan">
          {risk.treatment ? (
            <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
          ) : (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={treatmentActivity
                ? "Treatment controls or plan items are recorded on this risk. Reassess this risk to record a treatment strategy and rationale."
                : "Reassess this risk to record a treatment strategy and rationale."}
            >
              {treatmentActivity ? "Treatment strategy not set" : "No treatment plan yet"}
            </EmptyState>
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
              variant="first-use"
              placement="region"
              hint="Reassess this risk to link systems, entities or environments in scope."
            >
              No scope entries linked
            </EmptyState>
          )}
        </Region>
      )}
      {(annexACodes.length > 0 || (canManage && isoActive)) && (
        <Region
          title="ISO 27001 Annex A references"
          mark={{ kind: "framework", id: "iso-iec-27001" }}
          meta={annexACodes.length > 0 ? String(annexACodes.length) : undefined}
          actions={annexACodes.length > 0 && canOpenSoa ? (
            <Link href={iso27001Href({ section: "soa" })}>
              Open Statement of Applicability
            </Link>
          ) : undefined}
        >
          {annexACodes.length > 0 ? (
            <InlineFacts
              tone="body"
              items={annexACodes.map((code) => <RequirementCode key={code}>{code}</RequirementCode>)}
            />
          ) : (
            <EmptyState
              variant="first-use"
              placement="region"
              hint="Reassess this risk to associate ISO/IEC 27001:2022 Annex A control identifiers."
            >
              No Annex A references linked
            </EmptyState>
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
