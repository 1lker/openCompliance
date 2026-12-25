import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { ContentStack, InlineFacts, InlineRow, TightStack, Timeline, TimelineEntry } from "../ui/layout";
import { Person, type PersonRecord } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp, evidenceHref } from "../WorkspaceOverview";
import { buildTimelineFromHistory } from "./selectors";
import type { RemediationDisplayStatus, RemediationTask, ScheduleRun } from "./types";
import { TextLink } from "../ui/layout/TextLink";

export function RemediationStatusText({ status }: { status: RemediationDisplayStatus }) {
  return <LifecycleText kind="remediation" state={status} />;
}

/**
 * A person a task names (its owner, or who verified it), drawn as the person display the rest of the
 * product uses. No person is an empty owner slot, which says `No owner`.
 */
export function RemediationPerson({ person, viewer }: { person: PersonRecord | null; viewer: MemberViewer }) {
  const { t } = useTranslation("security-operations");
  const people = useMemberPeople(viewer);
  return person ? <>{people(person)}</> : <Person person={null} emptyLabel={t("assignment.noOwner")} />;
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
  const { t } = useTranslation("security-operations");
  const people = useMemberPeople(viewer);
  const entries = buildTimelineFromHistory(failureCheckId, failureRunId, observedAt, task, failureDetail);
  const historyTruncated = task?.historyTruncated === true;

  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <TightStack>
        <InlineRow justify="between">
          <Text type="label" id={headingId}>{t("remediation.timeline")}</Text>
          {historyTruncated && (
            <Text type="supporting" color="secondary">{t("remediation.latestEntries")}</Text>
          )}
        </InlineRow>
        <Text as="p" color="secondary">
          {t("remediation.stateChanges")}
        </Text>
      </TightStack>

      <Timeline aria-labelledby={headingId}>
        {entries.map((entry) => {
          const isFailure = entry.kind === "failed_observation";
          const isVerified = entry.kind === "verified";

          return (
            <TimelineEntry
              key={entry.id}
              icon={isFailure ? "oc:needsAttention" : isVerified ? "oc:statusOn" : entry.kind === "assigned" ? "oc:factOwner" : "oc:tasks"}
              tone={isFailure ? "error" : isVerified ? "success" : undefined}
              title={entry.summary}
              status={isFailure ? <CheckResultBadge result="failed" />
                : isVerified ? <RemediationStatusText status="verified" /> : undefined}
              at={<CheckTimestamp value={entry.occurredAt} />}
            >
              {isFailure && failureRun && (
                <Text type="supporting" color="secondary">
                  <Trans ns="security-operations" i18nKey="remediation.window" components={{
                    start: <CheckTimestamp value={failureRun.windowFrom} />,
                    end: <CheckTimestamp value={failureRun.windowUntil} />,
                  }} />
                </Text>
              )}
              {isVerified && entry.proofCheckId && (
                <InlineFacts items={[
                  <TextLink key="proof" href={evidenceHref(entry.proofCheckId)} type="inherit">
                    {t("remediation.laterCheck")}
                  </TextLink>,
                  entry.proofObservedAt && (
                    <Trans key="observed" ns="security-operations" i18nKey="remediation.observedAt" components={{ date: <CheckTimestamp value={entry.proofObservedAt} /> }} />
                  ),
                ]} />
              )}
              {isFailure && entry.detail && (
                <WrittenText as="p">
                  {entry.detail}
                </WrittenText>
              )}

              {entry.kind === "assigned" && (entry.actor || entry.owner) && (
                <InlineRow>
                  {entry.actor && people(entry.actor, t("remediation.assignedBy"))}
                  {entry.owner && people(entry.owner, t("common.owner"))}
                </InlineRow>
              )}

              {isVerified && entry.actor && people(entry.actor, t("remediation.verifiedBy"))}
            </TimelineEntry>
          );
        })}
      </Timeline>
    </ContentStack>
  );
}
