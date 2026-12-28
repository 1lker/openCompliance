import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import {
  BreachClockText,
  INCIDENT_KIND_LABELS,
  IncidentSeverityMark,
  IncidentStateText,
  NOTIFICATION_DECISION_LABELS,
} from "./display";
import type { SingleFactAction } from "./forms";
import { exerciseResult } from "./exercise";
import { incidentDetailHref } from "./route";
import { ReportClockMark } from "./reporting/ReportClock";
import { namedReport } from "./reporting/words";
import {
  isBreachKind,
  type IncidentDetail,
  type IncidentSettings,
  type IncidentSummary,
} from "./types";
import { PeekNotFound } from "../ui/states";

export interface IncidentPeekProps {
  isOpen: boolean;
  incidentId: string | null;
  summary: IncidentSummary | null;
  detail: IncidentDetail | null;
  settings?: IncidentSettings;
  isLoading: boolean;
  isError: boolean;
  notFound: boolean;
  canManage: boolean;
  returnQuery: string | null;
  hasNavigation?: boolean;
  onPrevious?: () => void;
  onNext?: () => void;
  onClose: () => void;
  onRetry: () => void;
  onEdit: (incident: IncidentDetail) => void;
  onAddTimeline: (incident: IncidentDetail) => void;
  onEditBreach: (incident: IncidentDetail) => void;
  onCloseIncident: (incident: IncidentDetail) => void;
  onSingleFact: (action: SingleFactAction, incident: IncidentSummary | IncidentDetail) => void;
}

/**
 * Heavy-record side peek over the incidents register (DESIGN.md 1.2, 1.3 & Pattern 1).
 * Uses `PeekPanel` (src/ui/overlay) with Previous/Next (`K`/`J`), `MoreMenu`, <= 5 vertical
 * facts, and `Open full record` + primary action in the footer.
 */
export default function IncidentPeek({
  isOpen,
  incidentId,
  summary,
  detail,
  settings,
  isLoading,
  isError,
  notFound,
  canManage,
  returnQuery,
  hasNavigation,
  onPrevious,
  onNext,
  onClose,
  onRetry,
  onEdit,
  onAddTimeline,
  onEditBreach,
  onCloseIncident,
  onSingleFact,
}: IncidentPeekProps) {
  const { t } = useTranslation("incidents-actions-registers");
  const record = detail ?? summary;

  const subtitle = record
    ? [record.reference, INCIDENT_KIND_LABELS[record.kind], record.isExercise ? t("exercise") : null]
      .filter(Boolean)
      .join(" · ")
    : undefined;

  const menuItems: MoreMenuProps["items"] = record && canManage
    ? [
      ...(detail && record.state !== "closed" ? [{ id: "edit", label: t("editIncident"), onClick: () => onEdit(detail) }] : []),
      ...(record.state !== "closed"
        ? [
          { id: "owner", label: t("changeOwner"), onClick: () => onSingleFact("owner", record) },
          { id: "severity", label: t("changeSeverity"), onClick: () => onSingleFact("severity", record) },
        ]
        : []),
      {
        id: "state",
        label: record.state === "closed" ? t("reopenIncident") : t("changeStatus"),
        onClick: () => onSingleFact("state", record),
      },
      ...(detail && record.state !== "closed"
        ? [{
          id: "breach",
          label: isBreachKind(record.kind) ? t("updateBreachAssessment") : t("flagAsPersonalDataBreach"),
          onClick: () => onEditBreach(detail),
        }]
        : []),
      { id: "engagement", label: t("pinToEngagement"), onClick: () => onSingleFact("engagement", record) },
      ...(detail && record.state !== "closed"
        ? [
          { type: "divider" as const },
          { id: "close", label: record.isExercise ? t("closeExercise") : t("closeIncident"), onClick: () => onCloseIncident(detail) },
        ]
        : []),
    ]
    : [];

  const fullHref = record ? incidentDetailHref(record.id, { from: returnQuery }) : null;
  const primaryAction = detail && canManage && detail.state !== "closed"
    ? detail.state === "resolved"
      ? <Button label={detail.isExercise ? t("closeExercise") : t("closeIncident")} variant="primary" onClick={() => onCloseIncident(detail)} />
      : <Button label={t("addTimelineEntry")} variant="primary" onClick={() => onAddTimeline(detail)} />
    : null;

  const footer = fullHref ? (
    <>
      <Button label={t("openFullRecord")} variant="secondary" href={fullHref} />
      {primaryAction}
    </>
  ) : undefined;

  const result = exerciseResult(detail?.exercise ?? null);
  const breach = detail?.breachAssessment ?? record?.breach ?? null;

  return (
    <PeekPanel
      title={record?.title ?? t("incident")}
      subtitle={subtitle}
      status={!notFound && record ? <IncidentStateText state={record.state} /> : undefined}
      isOpen={isOpen && incidentId !== null}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={record && menuItems.length > 0 ? (
        <MoreMenu
          label={t("moreActionsForRecord", { title: record.title })}
          alignment="end"
          items={menuItems}
        />
      ) : undefined}
      footer={footer}
      focusKey={incidentId}
    >
      <ContentStack>
        {isError && (
          <PageFailure
            kind={record ? "refresh" : "load"}
            announcement="alert"
            title={record ? t("couldNotRefreshIncidentDetails") : t("couldNotLoadIncident")}
            description={record ? t("showingTheLastLoadedSummary") : undefined}
            onRetry={onRetry}
          />
        )}

        {notFound ? (
          <PeekNotFound title={t("incidentNotFound")} description={t("itMayNotExistOrItMay")} />
        ) : !record && isLoading ? (
          <PeekSkeleton label={t("loadingIncidentPreview")} />
        ) : record && (
          <Facts
            placement="peek"
            items={[
              ...(result ? [{ label: t("exerciseResults"), value: <Text>{result}</Text> }] : []),
              {
                label: t("severity"),
                value: <IncidentSeverityMark severity={record.severity} settings={settings} />,
              },
              {
                label: t("owner"),
                value: <Person person={record.owner} operator={record.ownerActive ? undefined : false} />,
              },
              {
                label: t("detected"),
                value: <DateText value={record.detectedAt} withTime />,
              },
              ...(isBreachKind(record.kind) ? [{
                label: t("label72HourDeadline"),
                value: <BreachClockText breach={breach} />,
              }] : []),
              ...(record.nextReport ? [{
                label: namedReport(record.nextReport.law, record.nextReport.report),
                value: <ReportClockMark report={{ ...record.nextReport, submittedAt: null }} />,
              }] : []),
              ...(record.affectedSystemsCount > 0 ? [{
                label: t("affectedSystems"),
                value: <Text>{t("affectedSystemCount", { count: record.affectedSystemsCount, affectedSystemsCount: formatCount(record.affectedSystemsCount) })}</Text>,
              }] : []),
              ...(isBreachKind(record.kind) && breach ? [{
                label: t("notificationDecision"),
                value: <Text>
                  {breach.restrictedFieldsRedacted
                    ? t("redacted")
                    : NOTIFICATION_DECISION_LABELS[breach.authorityNotificationDecision]}
                </Text>,
              }] : []),
              {
                label: t("timeline"),
                value: <Text hasTabularNumbers>
                  {t("entry", { count: record.timelineCount, timelineCount: formatCount(record.timelineCount) })}
                </Text>,
              },
            ]}
          />
        )}
      </ContentStack>

      {!notFound && record && record.description && (
        <PeekBlock title={t("description")}>
          <WrittenText as="p">{record.description}</WrittenText>
        </PeekBlock>
      )}
    </PeekPanel>
  );
}
