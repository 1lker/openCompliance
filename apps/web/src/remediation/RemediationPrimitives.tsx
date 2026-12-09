import { Banner } from "@astryxdesign/core/Banner";
import { Heading } from "@astryxdesign/core/Heading";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useMemo } from "react";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { ContentStack, DividerRows, InlineFacts, InlineRow, TightStack } from "../ui/layout";
import { Person, type PersonRecord } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp, evidenceHref } from "../WorkspaceOverview";
import { buildTimelineFromHistory } from "./selectors";
import type { RemediationDisplayStatus, RemediationTask, ScheduleRun } from "./types";

export function RemediationStatusText({ status }: { status: RemediationDisplayStatus }) {
  return <LifecycleText kind="remediation" state={status} />;
}

/**
 * A person a task names (its owner, or who verified it), drawn as the person display the rest of the
 * product uses. No person is an empty owner slot, which says `No owner`.
 */
export function RemediationPerson({ person, viewer }: { person: PersonRecord | null; viewer: MemberViewer }) {
  const people = useMemberPeople(viewer);
  return person ? <>{people(person)}</> : <Person person={null} />;
}

export function TabularTimestamp({ value }: { value: string }) {
  return (
    <Text hasTabularNumbers>
      <CheckTimestamp value={value} />
    </Text>
  );
}

export interface RemediationTimelineProps {
  viewer: MemberViewer;
  failureCheckId: string;
  failureRunId: string | null;
  observedAt: string;
  failureRun: ScheduleRun | null;
  task: RemediationTask | null;
  failureDetail?: string;
  headingId?: string;
}

export function RemediationTimeline({
  viewer,
  failureCheckId,
  failureRunId,
  observedAt,
  failureRun,
  task,
  failureDetail,
  headingId = "remediation-timeline-heading",
}: RemediationTimelineProps) {
  const people = useMemberPeople(viewer);
  const entries = useMemo(
    () => buildTimelineFromHistory(failureCheckId, failureRunId, observedAt, task, failureDetail),
    [failureCheckId, failureDetail, failureRunId, observedAt, task],
  );
  const historyTruncated = task?.historyTruncated === true;

  return (
    <ContentStack>
      <TightStack>
        <InlineRow justify="between">
          <Heading level={4} id={headingId}>Remediation timeline</Heading>
          {historyTruncated && (
            <Text type="supporting" color="secondary">Latest 30 entries shown</Text>
          )}
        </InlineRow>
        <Text as="p" color="secondary">
          Recorded state changes, newest first.
        </Text>
      </TightStack>

      {historyTruncated && (
        <Banner
          status="info"
          isDismissable
          title="Showing the latest 30 remediation history entries"
          description="Earlier assignment events remain retained in the workspace audit database."
        />
      )}

      <DividerRows as="ol" kind="log" aria-labelledby={headingId}>
        {entries.map((entry) => {
          const isFailure = entry.kind === "failed_observation";
          const isVerified = entry.kind === "verified";
          const markerIcon = isFailure ? "close" : isVerified ? "checkDouble" : "wrench";

          return (
            <TightStack key={entry.id}>
              <InlineRow>
                <Icon icon={markerIcon} size="sm" />
                <Text type="label" weight="semibold">{entry.summary}</Text>
                {isFailure && <CheckResultBadge result="failed" />}
                {isVerified && <RemediationStatusText status="verified" />}
              </InlineRow>

              <InlineFacts
                items={[
                  <CheckTimestamp key="at" value={entry.occurredAt} />,
                  isFailure && failureRun && (
                    <>
                      Window <CheckTimestamp value={failureRun.windowFrom} /> to{" "}
                      <CheckTimestamp value={failureRun.windowUntil} />
                    </>
                  ),
                  isVerified && entry.proofCheckId && (
                    <Link key="proof" href={evidenceHref(entry.proofCheckId)} type="inherit" hasUnderline>
                      Later passing check
                    </Link>
                  ),
                  isVerified && entry.proofCheckId && entry.proofObservedAt && (
                    <>
                      observed <CheckTimestamp value={entry.proofObservedAt} />
                    </>
                  ),
                ]}
              />

              {isFailure && entry.detail && (
                <WrittenText as="p">
                  {entry.detail}
                </WrittenText>
              )}

              {entry.kind === "assigned" && (entry.actor || entry.owner) && (
                <InlineRow>
                  {entry.actor && people(entry.actor, "Assigned by")}
                  {entry.owner && people(entry.owner, "Owner")}
                </InlineRow>
              )}

              {isVerified && entry.actor && people(entry.actor, "Verified by")}
            </TightStack>
          );
        })}
      </DividerRows>
    </ContentStack>
  );
}
