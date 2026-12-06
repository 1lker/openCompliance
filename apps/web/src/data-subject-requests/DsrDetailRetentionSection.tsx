import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { formatDate } from "../ui/format";
import { Panel } from "../ui/Panel";
import { Person, personName } from "../ui/Person";
import { Region } from "../ui/Region";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { isDsrClosed } from "./format";
import type { DataSubjectRequestDetail, DsrAuditEvent, DsrSettings } from "./types";

const ISO_DATE_IN_TEXT = /\b(\d{4}-\d{2}-\d{2})\b/g;

const EVENT_LABELS: Record<string, string> = {
  dsr_created: "Request logged",
  dsr_updated: "Request details updated",
  dsr_owner_changed: "Owner changed",
  dsr_identity_updated: "Identity verification updated",
  dsr_clock_paused: "Clock paused for identity verification",
  dsr_clock_resumed: "Statutory clock resumed",
  dsr_deadline_extended: "Statutory deadline extended",
  dsr_workflow_updated: "Workflow progress updated",
  dsr_responded: "Response recorded and request closed",
  dsr_anonymised: "Identifying details anonymised",
  dsr_engagement_selected: "Selected for audit engagement",
  dsr_engagement_removed: "Removed from audit engagement",
};

function eventTitle(kind: string): string {
  if (Object.hasOwn(EVENT_LABELS, kind)) return EVENT_LABELS[kind]!;
  const cleaned = kind.replace(/^dsr_/, "").replace(/_/g, " ").trim();
  return cleaned ? `${cleaned[0]!.toUpperCase()}${cleaned.slice(1)}` : "Activity recorded";
}

function formatEventDetail(detail: string): string {
  return detail.replace(ISO_DATE_IN_TEXT, (iso) => formatDate(iso));
}

function AuditEventRow({ event }: { event: DsrAuditEvent }) {
  return (
    <ListItem
      label={<Text type="body">{eventTitle(event.kind)}</Text>}
      description={(
        <VStack gap={1}>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{event.actor ? personName(event.actor) : "Workspace"}</Fact>
            <Fact><DateText value={event.occurredAt} withTime /></Fact>
          </Text>
          {event.detail && <WrittenText type="body">{formatEventDetail(event.detail)}</WrittenText>}
        </VStack>
      )}
    />
  );
}

export type DsrDetailRetentionSectionProps = {
  request: DataSubjectRequestDetail;
  settings: DsrSettings;
  narrow: boolean;
};

/**
 * Retention & audit trail section: configured retention rule, personal data anonymisation state,
 * and chronological audit trail proving receipt, verification, extensions, pauses, and response.
 */
export function DsrDetailRetentionSection({ request, settings, narrow }: DsrDetailRetentionSectionProps) {
  const closed = isDsrClosed(request);
  const eventCount = request.events.length;
  const meta = eventCount === 1 ? "1 event" : `${eventCount} events`;

  return (
    <Region title="Retention and audit trail" meta={meta}>
      <Panel>
        <VStack gap={4}>
          <MetadataList
            orientation={narrow ? "vertical" : "horizontal"}
            columns={narrow ? undefined : "multi"}
            label={narrow ? { position: "top" } : undefined}
          >
            <MetadataListItem label="Retention rule">
              {settings.retentionDays === 1
                ? "1 day after closure"
                : `${settings.retentionDays} days after closure`}
            </MetadataListItem>
            <MetadataListItem label="Personal data state">
              {request.anonymisedAt ? (
                <StatusMark
                  form="done"
                  label="Anonymised"
                  detail={<DateText value={request.anonymisedAt} />}
                />
              ) : closed ? (
                <StatusMark form="progress" label="Retained until anonymised" />
              ) : (
                <StatusMark form="plain" label="Active request" />
              )}
            </MetadataListItem>
            <MetadataListItem label="Deadline audit trail">
              Kept permanently
            </MetadataListItem>
            <MetadataListItem label={request.anonymisedAt ? "Anonymised by" : "Logged by"}>
              <Person person={request.anonymisedAt ? request.anonymisedBy : request.createdBy} />
            </MetadataListItem>
          </MetadataList>

          <Divider />

          <VStack gap={2}>
            <Heading level={3}>Audit timeline</Heading>
            {eventCount === 0 ? (
              <Text type="body" color="secondary">No audit events recorded yet.</Text>
            ) : (
              <List aria-label="Request audit trail" hasDividers>
                {request.events.map((event) => (
                  <AuditEventRow key={event.id} event={event} />
                ))}
              </List>
            )}
          </VStack>
        </VStack>
      </Panel>
    </Region>
  );
}
