import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ApiError, WorkspaceAccess } from "../api";
import { useMemberPeople } from "../people/useMemberPeople";
import { ContentStack, InlineRow, ItemLines, Page, RegisterTable } from "../ui/layout";
import type { PersonRecord } from "../ui/Person";
import { WorkspacePending } from "../WorkspaceFeedback";
import { CheckTimestamp } from "../WorkspaceOverview";
import { ActivityRecordDetails, type InlinePersonRenderer } from "./ActivityRecordCell";
import { actionLabel, eventActor } from "./eventLabels";
import type { ActivityEvent } from "./transport";
import { useWorkspaceActivity } from "./useWorkspaceActivity";

function NarrowActivityRow({
  event,
  renderPerson,
  selfMemberId,
}: {
  event: ActivityEvent;
  renderPerson: InlinePersonRenderer;
  selfMemberId: string;
}) {
  return (
    <ItemLines>
      <Text weight="semibold">{actionLabel(event)}</Text>
      <InlineRow>
        {renderPerson(eventActor(event))}
        <Text type="supporting" color="secondary" hasTabularNumbers>
          <CheckTimestamp value={event.recordedAt} />
        </Text>
      </InlineRow>
      <ActivityRecordDetails
        event={event}
        renderPerson={renderPerson}
        selfMemberId={selfMemberId}
        compact
      />
    </ItemLines>
  );
}

/**
 * DESIGN.md pattern 17 (Activity log): newest-first server-paged table of workspace events with
 * Time, Actor, Action and Record columns at 768 px and 1440 px, stacked rows below 640 px, inline
 * Person ("Avatar · Name · You" on one line), and shared Pagination with Retry keeping shown rows.
 */
export default function WorkspaceActivity({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const activity = useWorkspaceActivity(access, onAccessChange);
  const people = useMemberPeople(access);
  // Passing a defined (empty) relationship keeps Person inline so avatar, name and "You" sit on one line.
  const renderPerson: InlinePersonRenderer = (member: PersonRecord | string, relationship = "") =>
    people(member, relationship);

  if (activity.unavailable) {
    return (
      <Page type="register">
        <Banner
          status="warning"
          role="alert"
          title={<Heading level={2}>Activity unavailable</Heading>}
          description="Could not confirm access to activity in this workspace."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  const retryButton = (
    <Button
      label="Retry"
      variant="secondary"
      isLoading={activity.isFetching && activity.failure !== null}
      onClick={activity.retry}
    />
  );

  if (!activity.data) {
    return activity.failure ? (
      <Page type="register">
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load activity</Heading>}
          endContent={retryButton}
        />
      </Page>
    ) : (
      <WorkspacePending view="activity" />
    );
  }

  const { events } = activity.data;
  if (events.length === 0 && activity.page === 1 && !activity.failure) {
    return (
      <Page type="register">
        <EmptyState
          title="No activity yet"
          description="Recorded workspace events will appear here."
          headingLevel={2}
        />
      </Page>
    );
  }

  const columns: TableColumn<ActivityEvent>[] = [
    {
      key: "time",
      header: "Time",
      width: proportional(2),
      renderCell: (event) => (
        <Text hasTabularNumbers>
          <CheckTimestamp value={event.recordedAt} />
        </Text>
      ),
    },
    {
      key: "actor",
      header: "Actor",
      width: proportional(3),
      renderCell: (event) => renderPerson(eventActor(event)),
    },
    {
      key: "action",
      header: "Action",
      width: proportional(3),
      renderCell: (event) => <Text weight="semibold">{actionLabel(event)}</Text>,
    },
    {
      key: "record",
      header: "Record",
      width: proportional(4),
      renderCell: (event) => (
        <ActivityRecordDetails
          event={event}
          renderPerson={renderPerson}
          empty={<Text color="secondary">Workspace</Text>}
        />
      ),
    },
  ];
  const narrowColumns: TableColumn<ActivityEvent>[] = [
    {
      key: "event",
      header: "Activity",
      width: proportional(1),
      renderCell: (event) => (
        <NarrowActivityRow
          event={event}
          renderPerson={renderPerson}
          selfMemberId={access.memberId}
        />
      ),
    },
  ];

  const pagingDisabled = !activity.settled || (activity.failure !== null && activity.isFetching);
  const showPagination = activity.page > 1 || activity.hasMore;
  const pagination = showPagination ? (
    <Pagination
      variant="none"
      page={activity.page}
      hasMore={activity.hasMore}
      onChange={activity.goTo}
      isDisabled={pagingDisabled}
      label="Activity pages"
    />
  ) : undefined;
  const notice = activity.failure ? (
    <Banner
      status="error"
      role="alert"
      title={(
        <Heading level={2}>
          {activity.page > 1 ? "Could not load older activity" : "Could not refresh activity"}
        </Heading>
      )}
      description={activity.loadedAt
        ? <>Showing events loaded <CheckTimestamp value={new Date(activity.loadedAt).toISOString()} />.</>
        : "Showing the last loaded page."}
      endContent={retryButton}
    />
  ) : undefined;

  return (
    <Page type="register" notice={notice}>
      <ContentStack as="section" aria-label="Recorded workspace activity">
        {events.length === 0 ? (
          <>
            <EmptyState
              isCompact
              title={activity.page === 1 ? "No activity yet" : "No older activity on this page"}
              description={activity.page === 1
                ? "Recorded workspace events will appear here."
                : "Return to the previous page to see newer events."}
              headingLevel={2}
            />
            {pagination}
          </>
        ) : (
          <RegisterTable
            kind="log"
            aria-label="Activity events"
            aria-busy={!activity.settled}
            data={events}
            idKey="id"
            columns={columns}
            narrowColumns={narrowColumns}
            verticalAlign="middle"
            pagination={pagination}
          />
        )}
      </ContentStack>
    </Page>
  );
}
