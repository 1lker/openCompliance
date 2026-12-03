import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo } from "react";
import { CheckResult, CheckTimestamp, evidenceHref } from "../WorkspaceOverview";
import { buildTimelineFromHistory } from "./selectors";
import type { RemediationDisplayStatus, RemediationTask, ScheduleRun } from "./types";

const remediationStatusMeta = {
  unassigned: { label: "Unassigned", icon: "info", variant: "neutral" },
  open: { label: "Open", icon: "wrench", variant: "orange" },
  verified: { label: "Verified", icon: "checkDouble", variant: "green" },
} as const;

export function RemediationStatusBadge({ status }: { status: RemediationDisplayStatus }) {
  const { label, icon, variant } = remediationStatusMeta[status];
  return (
    <Badge
      className="remediation-badge"
      variant={variant}
      icon={<Icon icon={icon} />}
      label={<span className="remediation-badge-label">{label}</span>}
    />
  );
}

export function TabularTimestamp({ value }: { value: string }) {
  return (
    <Text hasTabularNumbers className="remediation-time">
      <CheckTimestamp value={value} />
    </Text>
  );
}

export interface RemediationTimelineProps {
  failureCheckId: string;
  failureRunId: string | null;
  observedAt: string;
  failureRun: ScheduleRun | null;
  task: RemediationTask | null;
  failureDetail?: string;
  headingId?: string;
}

export function RemediationTimeline({
  failureCheckId,
  failureRunId,
  observedAt,
  failureRun,
  task,
  failureDetail,
  headingId = "remediation-timeline-heading",
}: RemediationTimelineProps) {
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
              <Badge variant="neutral" label="Latest 30 entries shown" />
            )}
          </HStack>
          <Text as="p" type="supporting" color="secondary">
            Chronological audit history recorded from actual state changes (idempotent no-op retries do not duplicate entries).
          </Text>
        </VStack>

        {historyTruncated && (
          <Banner
            status="info"
            title="Showing the latest 30 remediation history entries"
            description="Earlier assignment events remain retained in the workspace audit database."
          />
        )}

        <ol className="remediation-timeline" aria-labelledby={headingId}>
          {entries.map((entry) => {
            const isFailure = entry.kind === "failed_observation";
            const isVerified = entry.kind === "verified";
            const markerModifier = isFailure
              ? "remediation-timeline-marker--failed"
              : isVerified
                ? "remediation-timeline-marker--verified"
                : "";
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
                    {isFailure && <CheckResult status="failed" />}
                    {!isFailure && !isVerified && <RemediationStatusBadge status="open" />}
                    {entry.currentOwnerRemoved && <Badge variant="neutral" label="Owner removed" />}
                    {isVerified && (
                      <>
                        <CheckResult status="passed" />
                        <RemediationStatusBadge status="verified" />
                      </>
                    )}
                  </HStack>

                  <Text type="supporting" color="secondary" hasTabularNumbers className="remediation-time">
                    <CheckTimestamp value={entry.occurredAt} />
                  </Text>

                  {isFailure && (
                    <VStack gap={1}>
                      <HStack gap={2} wrap="wrap" vAlign="center">
                        <Text type="supporting" color="secondary">Check</Text>
                        <Code color="secondary" className="remediation-code-wrap">{failureCheckId}</Code>
                        {(failureRun?.id ?? failureRunId) && (
                          <>
                            <Text type="supporting" color="secondary">Run</Text>
                            <Code color="secondary" className="remediation-code-wrap">
                              {failureRun?.id ?? failureRunId}
                            </Code>
                          </>
                        )}
                        {failureRun && (
                          <Code color="secondary" className="remediation-code-wrap">
                            {failureRun.ruleVersion}
                          </Code>
                        )}
                      </HStack>
                      {failureRun && (
                        <Text type="supporting" color="secondary" hasTabularNumbers className="remediation-time">
                          Window <CheckTimestamp value={failureRun.windowFrom} /> to{" "}
                          <CheckTimestamp value={failureRun.windowUntil} />
                        </Text>
                      )}
                    </VStack>
                  )}

                  {entry.kind === "assigned" && (
                    <HStack gap={2} wrap="wrap" vAlign="center">
                      {entry.actorId && (
                        <Text type="supporting" color="secondary">
                          By <Code className="remediation-code-wrap">{entry.actorId}</Code>
                        </Text>
                      )}
                      {entry.ownerId && (
                        <Text type="supporting" color="secondary">
                          Owner <Code className="remediation-code-wrap">{entry.ownerId}</Code>
                        </Text>
                      )}
                      {entry.taskId && (
                        <Text type="supporting" color="secondary">
                          Task <Code color="secondary" className="remediation-code-wrap">{entry.taskId}</Code>
                        </Text>
                      )}
                    </HStack>
                  )}

                  {entry.kind === "verified" && (
                    <VStack gap={1}>
                      <HStack gap={2} wrap="wrap" vAlign="center">
                        {entry.actorId && (
                          <>
                            <Text type="supporting" color="secondary">Verified by</Text>
                            <Code className="remediation-code-wrap">{entry.actorId}</Code>
                          </>
                        )}
                        {entry.proofRunId && (
                          <>
                            <Text type="supporting" color="secondary">Run</Text>
                            <Code color="secondary" className="remediation-code-wrap">{entry.proofRunId}</Code>
                          </>
                        )}
                      </HStack>
                      {entry.proofCheckId && (
                        <HStack gap={2} wrap="wrap" vAlign="center">
                          <Text type="supporting" color="secondary">Proof check</Text>
                          <Link href={evidenceHref(entry.proofCheckId)} hasUnderline>
                            <Code className="remediation-code-wrap">{entry.proofCheckId}</Code>
                          </Link>
                          {entry.proofObservedAt && (
                            <Text type="supporting" color="secondary" hasTabularNumbers className="remediation-time">
                              Observed <CheckTimestamp value={entry.proofObservedAt} />
                            </Text>
                          )}
                        </HStack>
                      )}
                    </VStack>
                  )}

                  {entry.detail && (
                    <Text as="p" type="supporting" color="secondary" className="remediation-plan-text">
                      {entry.detail}
                    </Text>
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
