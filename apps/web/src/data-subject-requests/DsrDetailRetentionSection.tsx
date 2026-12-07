import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { formatDate } from "../ui/format";
import { Person, personName } from "../ui/Person";
import { Region } from "../ui/Region";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { dsrKeys, listDataSubjectRequestEvents } from "./api";
import { isDsrClosed } from "./format";
import type { DataSubjectRequestDetail, DsrAuditEvent, DsrEventKind, DsrSettings } from "./types";

const ISO_DATE_IN_TEXT = /\b(\d{4}-\d{2}-\d{2})\b/g;

/** Exhaustive human-readable labels for the 12 `dsr_events.kind` values emitted by the API. */
const EVENT_LABELS: Record<DsrEventKind, string> = {
  created: "Request logged",
  edited: "Request details edited",
  owner_changed: "Owner changed",
  identity_updated: "Identity verification updated",
  clock_paused: "Clock paused for identity verification",
  clock_resumed: "Statutory clock resumed",
  deadline_extended: "Statutory deadline extended",
  workflow_updated: "Workflow progress updated",
  closed: "Response recorded and request closed",
  anonymised: "Identifying details anonymised",
  engagement_selected: "Selected for audit engagement",
  engagement_removed: "Removed from audit engagement",
};

function eventTitle(kind: DsrEventKind): string {
  return EVENT_LABELS[kind];
}

function formatEventDetail(detail: string): string {
  return detail.replace(ISO_DATE_IN_TEXT, (iso) => formatDate(iso));
}

function AuditEventRow({ event }: { event: DsrAuditEvent }) {
  return (
    <ListItem
      label={<Text>{eventTitle(event.kind)}</Text>}
      description={(
        <VStack gap={1}>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{event.actor ? personName(event.actor) : "Workspace"}</Fact>
            <Fact><DateText value={event.occurredAt} withTime /></Fact>
          </Text>
          {event.detail && <WrittenText>{formatEventDetail(event.detail)}</WrittenText>}
        </VStack>
      )}
    />
  );
}

export type DsrDetailRetentionSectionProps = {
  access: WorkspaceAccess;
  request: DataSubjectRequestDetail;
  settings: DsrSettings;
  narrow: boolean;
  onAccessChange: (error?: ApiError) => void;
};

/**
 * Retention & audit trail section (unframed, aligned on the left content line): configured
 * retention rule (or "Not set"), personal data anonymisation state, and cursor-paged chronological
 * audit trail with the standard Astryx `Pagination` bar.
 */
export function DsrDetailRetentionSection({
  access,
  request,
  settings,
  narrow,
  onAccessChange,
}: DsrDetailRetentionSectionProps) {
  const closed = isDsrClosed(request);
  const [cursors, setCursors] = useState<Array<string | null>>([null]);

  const pageNumber = cursors.length;
  const currentCursor = cursors[pageNumber - 1] ?? null;

  const eventsQuery = useQuery({
    queryKey: dsrKeys.events(access, request.id, currentCursor),
    queryFn: ({ signal }) => listDataSubjectRequestEvents(request.id, currentCursor, signal),
    enabled: currentCursor !== null,
    placeholderData: keepPreviousData,
  });

  const failure = eventsQuery.error;
  useEffect(() => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChange(failure);
    }
  }, [failure, onAccessChange]);

  const events = currentCursor === null ? request.events : (eventsQuery.data?.events ?? request.events);
  const totalEvents = currentCursor === null ? request.eventsTotal : (eventsQuery.data?.total ?? request.eventsTotal);
  const nextBefore = currentCursor === null
    ? request.eventsNextBefore
    : (eventsQuery.data?.nextBefore ?? null);

  const meta = totalEvents === 1 ? "1 event" : `${totalEvents} events`;
  const retentionText = settings.retentionDays === null
    ? "Not set"
    : settings.retentionDays === 1
      ? "1 day after closure"
      : `${settings.retentionDays.toLocaleString("en")} days after closure`;

  function handlePageChange(target: number) {
    if (target < pageNumber && pageNumber > 1) {
      setCursors((current) => current.slice(0, Math.max(1, target)));
    } else if (target > pageNumber && nextBefore !== null) {
      setCursors((current) => [...current, nextBefore]);
    }
  }

  return (
    <Region title="Retention and audit trail" meta={meta}>
      <VStack gap={4}>
        <MetadataList
          columns="multi"
          orientation={narrow ? "vertical" : "horizontal"}
          label={{ position: "top" }}
        >
          <MetadataListItem label="Retention rule">
            {retentionText}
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

        <VStack gap={2}>
          <Heading level={3}>Audit timeline</Heading>
          {currentCursor !== null && eventsQuery.isError && (
            <Banner
              status="warning"
              role="status"
              title={<Heading level={4}>Could not load older audit events</Heading>}
              description="Try loading this page of events again."
              endContent={<Button label="Retry" variant="secondary" onClick={() => void eventsQuery.refetch()} />}
            />
          )}
          {events.length === 0 ? (
            <Text color="secondary">No audit events recorded yet.</Text>
          ) : (
            <VStack gap={3}>
              <List aria-label="Request audit trail" hasDividers edge="flush">
                {events.map((event) => (
                  <AuditEventRow key={event.id} event={event} />
                ))}
              </List>
              {(pageNumber > 1 || nextBefore !== null) && (
                <Pagination
                  variant="none"
                  label="Audit trail pages"
                  page={pageNumber}
                  hasMore={nextBefore !== null}
                  onChange={handlePageChange}
                />
              )}
            </VStack>
          )}
        </VStack>
      </VStack>
    </Region>
  );
}
