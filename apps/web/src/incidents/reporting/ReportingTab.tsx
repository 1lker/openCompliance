import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { DateText } from "../../ui/DateText";
import {
  ContentStack, type FactItem, Facts, InlineRow, ItemLines, ListRow, MachineText, ProseMeasure, Region, Rows, TightStack,
} from "../../ui/layout";
import { TextLink } from "../../ui/layout/TextLink";
import { Person } from "../../ui/Person";
import { WrittenText } from "../../ui/WrittenText";
import type { AuthorityReportKind, IncidentDetail, IncidentReportingDuty, ReportingLaw } from "../types";
import { ReportClockMark } from "./ReportClock";
import { articleText, isDutyShown, isSent, lawName, lapsedLimitText, limitText, namedReport } from "./words";

/**
 * The reports each law asks for on this incident, with the deadline of every one. A person decides whether a law
 * applies and when its clock started; the page only counts from there.
 */
export function ReportingTab({ incident, canManage, onDecide, onRecord }: {
  incident: IncidentDetail;
  canManage: boolean;
  onDecide: (law: ReportingLaw) => void;
  onRecord: (law: ReportingLaw, report: AuthorityReportKind) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  return (
    <>
      {incident.reporting.filter(isDutyShown).map((duty) => (
        <DutyRegion
          key={duty.law}
          duty={duty}
          canManage={canManage}
          onDecide={() => onDecide(duty.law)}
          onRecord={(report) => onRecord(duty.law, report)}
        />
      ))}
      <Text type="supporting" color="secondary">{t("reporting.nationalRules")}</Text>
    </>
  );
}

function DutyRegion({ duty, canManage, onDecide, onRecord }: {
  duty: IncidentReportingDuty;
  canManage: boolean;
  onDecide: () => void;
  onRecord: (report: AuthorityReportKind) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const law = lawName(duty.law);
  if (!duty.decision) {
    return (
      <Region
        title={law}
        actions={canManage ? <Button label={t("reporting.decide", { law })} variant="secondary" onClick={onDecide} /> : undefined}
      >
        <Text color="secondary">{t("reporting.undecided", { law })}</Text>
      </Region>
    );
  }

  const notification = duty.reports.find((report) => report.report === "incident_notification");
  const canReportProgress = canManage && notification !== undefined && isSent(notification)
    && duty.reports.every((report) => report.report !== "progress_report" && (report.report !== "final_report" || !isSent(report)));
  const facts: FactItem[] = [
    {
      label: t("decision"),
      value: (
        <ItemLines>
          <Text>{t(`reporting.decision.${duty.decision}`)}</Text>
          <Person person={duty.decidedBy} inline />
          {duty.decidedAt && <Text type="supporting" color="secondary"><DateText value={duty.decidedAt} withTime /></Text>}
        </ItemLines>
      ),
    },
    ...(duty.awareAt ? [{ label: t("reporting.becameAware"), value: <DateText value={duty.awareAt} withTime /> }] : []),
    ...(duty.classifiedAt ? [{ label: t("reporting.classified"), value: <DateText value={duty.classifiedAt} withTime /> }] : []),
    ...(duty.handledAt ? [{ label: t("reporting.handled"), value: <DateText value={duty.handledAt} withTime /> }] : []),
    ...(duty.trustService ? [{ label: t("reporting.trustService"), value: <Text>{t("reporting.yes")}</Text> }] : []),
    { label: t("reporting.legalText"), value: <TextLink href={duty.sourceUrl} isExternalLink type="inherit" color="inherit">{duty.act}</TextLink> },
  ];

  return (
    <Region
      title={law}
      actions={canManage ? <Button label={t("reporting.edit", { law })} variant="secondary" onClick={onDecide} /> : undefined}
      menu={canReportProgress ? (
        <MoreMenu
          label={t("moreActionsForRecord", { title: law })}
          alignment="end"
          items={[{ id: "progress", label: t("reporting.recordProgress"), onClick: () => onRecord("progress_report") }]}
        />
      ) : undefined}
    >
      <ContentStack>
        {duty.reports.length > 0 && (
          <Rows aria-label={t("reporting.reportsOf", { law })}>
            {duty.reports.map((report) => {
              const title = t(`reporting.report.${report.report}`);
              const sent = isSent(report);
              return (
                <ListRow
                  key={report.report}
                  title={title}
                  status={<ReportClockMark report={report} />}
                  body={(
                    <TightStack>
                      <ItemLines>
                        <Text type="supporting" color="secondary">{[...report.limits.map(limitText), ...report.lapsedLimits.map(lapsedLimitText), articleText(report.citation)].join(" · ")}</Text>
                        {report.latestUpdateAt && (
                          <Text type="supporting" color="secondary">{t("reporting.latestUpdate")}: <DateText value={report.latestUpdateAt} withTime /></Text>
                        )}
                        {report.reference && (
                          <Text type="supporting" color="secondary">{t("reporting.reference")}: <MachineText as="span" type="supporting">{report.reference}</MachineText></Text>
                        )}
                        {report.delayReason && (
                          <Text type="supporting" color="secondary">{t("reasonForDelay")}: {report.delayReason}</Text>
                        )}
                      </ItemLines>
                      {canManage && !sent && report.dueAt && (
                        <InlineRow>
                          <Button
                            label={`${t("reporting.recordAsSent")}: ${namedReport(duty.law, report.report)}`}
                            variant="secondary"
                            onClick={() => onRecord(report.report)}
                          >
                            {t("reporting.recordAsSent")}
                          </Button>
                        </InlineRow>
                      )}
                    </TightStack>
                  )}
                  menu={canManage && sent ? (
                    <MoreMenu
                      label={t("moreActionsForRecord", { title: namedReport(duty.law, report.report) })}
                      alignment="end"
                      items={[{ id: "edit", label: t("reporting.editReport"), onClick: () => onRecord(report.report) }]}
                    />
                  ) : undefined}
                />
              );
            })}
          </Rows>
        )}
        <Facts placement="page" items={facts} />
        {duty.reason && (
          <ProseMeasure><Facts placement="stack" items={[{ label: t("reasoning"), value: <WrittenText>{duty.reason}</WrittenText> }]} /></ProseMeasure>
        )}
        {duty.restrictedFieldsRedacted && <Text color="secondary">{t("reporting.redacted")}</Text>}
      </ContentStack>
    </Region>
  );
}
