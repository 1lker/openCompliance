import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { useTranslation } from "react-i18next";
import { Scenarios } from "./Scenarios";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { iso27001Href } from "../iso27001-isms/route";
import { MemberPerson } from "../people/useMemberPeople";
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
  const { t } = useTranslation("policies-risks-checks");
  const canManage = reachesSection(access, "manageRisks") && !risk.closure;
  const canOpenSoa = !lacksViewCapability(access, "iso27001-isms");
  const annexACodes = risk.annexACodes ?? [];
  // Annex A only matters where ISO 27001 is active; codes already recorded still show.
  const isoActive = useIso27001Active(access);
  const treatmentActivity = treatmentActivitySummary(risk);

  return (
    <>
      {risk.closure && (
        <Region title={t("risks.closure")}>
          <ContentStack>
            <Facts placement="page">
              <MetadataListItem label={t("risks.closedBy")}>
                <TightStack>
                  <MemberPerson person={risk.closure.closedBy} inline />
                  <Text type="supporting" color="secondary">
                    <DateText value={risk.closure.closedAt} withTime />
                  </Text>
                </TightStack>
              </MetadataListItem>
            </Facts>
            <TightStack>
              <Text color="secondary">{t("risks.closureReason")}</Text>
              <WrittenText as="p">{risk.closure.reason}</WrittenText>
            </TightStack>
          </ContentStack>
        </Region>
      )}
      {risk.scenarios.length > 0 && (
        <Region title={t("translation:riskHistory.scenarios")} meta={formatInlineCount(risk.scenarios.length)}>
          <Scenarios scenarios={risk.scenarios} />
        </Region>
      )}

      {(Boolean(risk.treatment) || canManage) && (
        <Region title={t(risk.treatment ? "risks.treatmentRationale" : "risks.treatmentPlan")}>
          {risk.treatment ? (
            <WrittenText as="p">{risk.treatment.rationale}</WrittenText>
          ) : (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={treatmentActivity
                ? t("risks.missingStrategyHint")
                : t("risks.noPlanHint")}
            >
              {treatmentActivity ? t("risks.missingStrategy") : t("risks.noPlan")}
            </EmptyState>
          )}
        </Region>
      )}
      {(risk.scopeEntries.length > 0 || canManage) && (
        <Region title={t("risks.scopeEntries")} meta={risk.scopeEntries.length > 0 ? formatInlineCount(risk.scopeEntries.length) : undefined}>
          {risk.scopeEntries.length > 0 ? (
            <Rows aria-label={t("risks.scopeEntries")}>
              {risk.scopeEntries.map((entry) => (
                <ListItem key={entry.id} label={entry.name} description={t(`risks.scope.${entry.kind}`)} />
              ))}
            </Rows>
          ) : (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={t("risks.linkScopeHint")}
            >
              {t("risks.noScope")}
            </EmptyState>
          )}
        </Region>
      )}
      {(annexACodes.length > 0 || (canManage && isoActive)) && (
        <Region
          title={t("risks.annexReferences")}
          mark={{ kind: "framework", id: "iso-iec-27001" }}
          meta={annexACodes.length > 0 ? formatInlineCount(annexACodes.length) : undefined}
          actions={annexACodes.length > 0 && canOpenSoa ? (
            <Link href={iso27001Href({ section: "soa" })}>
              {t("risks.openSoa")}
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
              hint={t("risks.linkAnnexHint")}
            >
              {t("risks.noAnnex")}
            </EmptyState>
          )}
        </Region>
      )}
      <Region title={t("risks.recordDetails")}>
        <Facts placement="page">
          <MetadataListItem label={t("risks.revision")}>
            <Text hasTabularNumbers>{t("risks.revisionNumber", { revision: formatInlineCount(risk.revision) })}</Text>
          </MetadataListItem>
          <MetadataListItem label={t("risks.recordedBy")}>
            <TightStack>
              <MemberPerson person={risk.createdBy} inline />
              <Text type="supporting" color="secondary"><DateText value={risk.createdAt} withTime /></Text>
            </TightStack>
          </MetadataListItem>
          {risk.revision > 1 && (
            <MetadataListItem label={t("risks.lastReassessedBy")}>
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
