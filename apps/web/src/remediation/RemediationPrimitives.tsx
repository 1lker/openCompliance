import { Banner } from "@astryxdesign/core/Banner";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo } from "react";
import { CheckTimestamp, evidenceHref } from "../WorkspaceOverview";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { Person, type PersonRecord } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { buildTimelineFromHistory } from "./selectors";
import type { RemediationDisplayStatus, RemediationTask, ScheduleRun } from "./types";

export function RemediationStatusText({ status }: { status: RemediationDisplayStatus }) {
  return <LifecycleText kind="remediation" state={status} />;
}

/**
 * A person a task names (its owner, or who verified it), drawn as the person display the rest of the
 * product uses, with the relationship the task has to them ("Verified by") after the name. No person
 * is an empty owner slot, which says `No owner`.
 */
export function RemediationPerson({ person, viewer, relationship }: {
  person: PersonRecord | null; viewer: MemberViewer; relationship?: string;
}) {
  const people = useMemberPeople(viewer);
  return person ? <>{people(person, relationship)}</> : <Person person={null} />;
}

export function TabularTimestamp({ value }: { value: string }) {
  return (
    <Text hasTabularNumbers className="remediation-time">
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
    <Card className="remediation-card" padding={4}>
      <VStack gap={3}>
        <VStack gap={1}>
          <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
            <Heading level={4} id={headingId}>Remediation timeline</Heading>
            {historyTruncated && (
              <Text type="supporting" color="secondary">Latest 30 entries shown</Text>
            )}
          </HStack>
          <Text as="p" type="supporting" color="secondary">
            Chronological audit history recorded from actual state changes (idempotent no-op retries do not duplicate entries).
          </Text>
        </VStack>

        {historyTruncated && (
          <Banner
            status="info"
            isDismissable
            title="Showing the latest 30 remediation history entries"
            description="Earlier assignment events remain retained in the workspace audit database."
          />
        )}

        <ol className="remediation-timeline" aria-labelledby={headingId}>
          {entries.map((entry) => {
            const isFailure = entry.kind === "failed_observation";
            const isVerified = entry.kind === "verified";
            const markerModifier = isFailure ? "remediation-timeline-marker--failed" : "";
            const markerIcon = isFailure ? "close" : isVerified ? "checkDouble" : "wrench";

            return (
              <li key={entry.id} className="remediation-timeline-item">
                <div className="remediation-timeline-rail" aria-hidden="true">
                  <span className={`remediation-timeline-marker ${markerModifier}`}>
                    <Icon icon={markerIcon} size="sm" />
                  </span>
                </div>

                <VStack gap={1.5} className="remediation-timeline-body">
                  <HStack gap={2} wrap="wrap" vAlign="center">
                    <Text type="label" weight="semibold">{entry.summary}</Text>
                    {isFailure && <CheckResultBadge result="failed" />}
                    {isVerified && <RemediationStatusText status="verified" />}
                  </HStack>

                  <Text type="supporting" color="secondary" hasTabularNumbers className="remediation-time">
                    <CheckTimestamp value={entry.occurredAt} />
                  </Text>

                  {isFailure && entry.detail && (
                    <Text as="p" type="supporting" className="remediation-plan-text">
                      {entry.detail}
                    </Text>
                  )}

                  {isFailure && failureRun && (
                    <Text type="supporting" color="secondary" hasTabularNumbers className="remediation-time">
                      Window <CheckTimestamp value={failureRun.windowFrom} /> to{" "}
                      <CheckTimestamp value={failureRun.windowUntil} />
                    </Text>
                  )}

                  {entry.kind === "assigned" && (
                    <HStack gap={6} wrap="wrap" vAlign="start">
                      {entry.actor && people(entry.actor, "Assigned by")}
                      {entry.owner && people(entry.owner, "Owner")}
                    </HStack>
                  )}

                  {isVerified && (
                    <VStack gap={1.5}>
                      {entry.actor && people(entry.actor, "Verified by")}
                      {entry.proofCheckId && (
                        <Text type="supporting" color="secondary" hasTabularNumbers>
                          <Link href={evidenceHref(entry.proofCheckId)} hasUnderline>Later passing check</Link>
                          {entry.proofObservedAt && (
                            <> · observed <CheckTimestamp value={entry.proofObservedAt} /></>
                          )}
                        </Text>
                      )}
                    </VStack>
                  )}
                </VStack>
              </li>
            );
          })}
        </ol>
      </VStack>
    </Card>
  );
}
