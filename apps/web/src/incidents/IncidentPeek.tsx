import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineRow, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import {
  BreachClockText,
  INCIDENT_KIND_LABELS,
  IncidentSeverityText,
  IncidentStateText,
  NOTIFICATION_DECISION_LABELS,
} from "./display";
import type { SingleFactAction } from "./forms";
import { incidentDetailHref } from "./route";
import {
  isBreachKind,
  type IncidentDetail,
  type IncidentSettings,
  type IncidentSummary,
} from "./types";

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
 * facts, tab links with counts, and `Open full record` + primary action in the footer.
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
  const record = detail ?? summary;

  const subtitle = record
    ? [record.reference, INCIDENT_KIND_LABELS[record.kind], record.isExercise ? "Exercise" : null]
      .filter(Boolean)
      .join(" · ")
    : undefined;

  const menuItems: MoreMenuProps["items"] = record && canManage
    ? [
      ...(detail && record.state !== "closed" ? [{ id: "edit", label: "Edit incident", onClick: () => onEdit(detail) }] : []),
      ...(record.state !== "closed"
        ? [
          { id: "owner", label: "Change owner", onClick: () => onSingleFact("owner", record) },
          { id: "severity", label: "Change severity", onClick: () => onSingleFact("severity", record) },
        ]
        : []),
      {
        id: "state",
        label: record.state === "closed" ? "Reopen incident" : "Change status",
        onClick: () => onSingleFact("state", record),
      },
      ...(detail && record.state !== "closed"
        ? [{
          id: "breach",
          label: isBreachKind(record.kind) ? "Update breach assessment" : "Flag as personal data breach",
          onClick: () => onEditBreach(detail),
        }]
        : []),
      { id: "engagement", label: "Pin to engagement", onClick: () => onSingleFact("engagement", record) },
      ...(detail && record.state !== "closed"
        ? [
          { type: "divider" as const },
          { id: "close", label: "Close incident", onClick: () => onCloseIncident(detail) },
        ]
        : []),
    ]
    : [];

  const fullHref = record ? incidentDetailHref(record.id, { from: returnQuery }) : null;
  const primaryAction = detail && canManage && detail.state !== "closed"
    ? detail.state === "resolved"
      ? <Button label="Close incident" variant="primary" onClick={() => onCloseIncident(detail)} />
      : <Button label="Add timeline entry" variant="primary" onClick={() => onAddTimeline(detail)} />
    : null;

  const footer = fullHref ? (
    <>
      <Button label="Open full record" variant="secondary" href={fullHref} />
      {primaryAction}
    </>
  ) : undefined;

  const breach = detail?.breachAssessment ?? record?.breach ?? null;
  const detailLinksCount = detail
    ? detail.affectedSystems.length + detail.linkedControls.length + detail.linkedRisks.length + detail.linkedDocuments.length + detail.followUpItems.length
    : (record ? record.affectedSystemsCount + record.openFollowUpCount : 0);

  return (
    <PeekPanel
      title={record?.title ?? "Incident"}
      subtitle={subtitle}
      isOpen={isOpen && incidentId !== null}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={record && menuItems.length > 0 ? (
        <MoreMenu
          label={`More actions for ${record.title}`}
          alignment="end"
          items={menuItems}
        />
      ) : undefined}
      footer={footer}
      focusKey={incidentId}
    >
      <ContentStack>
        {!notFound && record && <IncidentStateText state={record.state} />}

        {isError && (
          <Banner
            status={record ? "warning" : "error"}
            role="alert"
            title={record ? "Could not refresh incident details." : "Could not load incident."}
            description={record ? "Showing the last loaded summary." : undefined}
            endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />}
          />
        )}

        {notFound ? (
          <EmptyState
            isCompact
            headingLevel={2}
            title="Incident not found"
            description="It may not exist, or it may not be shared with you."
          />
        ) : !record && isLoading ? (
          <PeekSkeleton label="Loading incident preview" />
        ) : record && (
          <Facts
            placement="peek"
            items={[
              {
                label: "Severity",
                value: <IncidentSeverityText severity={record.severity} settings={settings} />,
              },
              {
                label: "Owner",
                value: <Person person={record.owner} operator={record.ownerActive ? undefined : false} />,
              },
              {
                label: "Detected",
                value: <DateText value={record.detectedAt} withTime />,
              },
              ...(isBreachKind(record.kind) ? [{
                label: "72-hour deadline",
                value: <BreachClockText breach={breach} />,
              }] : []),
              {
                label: "Affected systems",
                value: record.affectedSystemsCount === 0
                  ? <Text color="secondary">None recorded</Text>
                  : <Text>{record.affectedSystemsCount === 1 ? "1 system" : `${record.affectedSystemsCount} systems`}</Text>,
              },
            ]}
          />
        )}
      </ContentStack>

      {!notFound && record && (
        <>
          <PeekBlock title="Description">
            {record.description
              ? <WrittenText as="p">{record.description}</WrittenText>
              : <Text color="secondary">No description recorded.</Text>}
          </PeekBlock>

          <PeekBlock title="Record sections">
            <Rows aria-label="Incident sections">
              <ListItem
                label={(
                  <InlineRow justify="between">
                    <Link href={incidentDetailHref(record.id, { tab: "timeline", from: returnQuery })} hasUnderline>
                      Timeline
                    </Link>
                    <Text type="supporting" color="secondary" hasTabularNumbers>{record.timelineCount}</Text>
                  </InlineRow>
                )}
              />
              {isBreachKind(record.kind) && (
                <ListItem
                  label={(
                    <InlineRow justify="between">
                      <Link href={incidentDetailHref(record.id, { tab: "breach", from: returnQuery })} hasUnderline>
                        Breach assessment
                      </Link>
                      {breach && (
                        <Text type="supporting" color="secondary">
                          {breach.restrictedFieldsRedacted
                            ? "Redacted"
                            : NOTIFICATION_DECISION_LABELS[breach.authorityNotificationDecision]}
                        </Text>
                      )}
                    </InlineRow>
                  )}
                />
              )}
              <ListItem
                label={(
                  <InlineRow justify="between">
                    <Link href={incidentDetailHref(record.id, { tab: "details", from: returnQuery })} hasUnderline>
                      Details
                    </Link>
                    <Text type="supporting" color="secondary" hasTabularNumbers>{detailLinksCount}</Text>
                  </InlineRow>
                )}
              />
              <ListItem
                label={(
                  <Link href={incidentDetailHref(record.id, { tab: "activity", from: returnQuery })} hasUnderline>
                    Activity
                  </Link>
                )}
              />
            </Rows>
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
