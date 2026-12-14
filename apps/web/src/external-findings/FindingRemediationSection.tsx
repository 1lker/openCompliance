import { Banner } from "@astryxdesign/core/Banner";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { SEVERITY_LABEL } from "../connector-remediation/AssignTaskDrawer";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { RemediationHistoryList } from "../remediation/RemediationHistoryList";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure, Region, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import type { FindingRemediation } from "./useFindingRemediation";

export interface FindingRemediationSectionProps {
  remediation: FindingRemediation;
  access: WorkspaceAccess;
}

/**
 * External finding remediation section (IAN-421 & IAN-422): the task's facts and history. The state's one primary
 * step (Assign remediation, Record fix or Verify fix) sits in the page header; Send back and Replace fix stay beside
 * this region's heading, and Change owner in its menu.
 */
export function FindingRemediationSection({ remediation, access }: FindingRemediationSectionProps) {
  const { state, task, blockedBySod, isOpen, isVerified, sentBackAt, canAssign, isResolved, actionError } = remediation;

  return (
    <ContentStack>
      <Region
        title="Remediation"
        actions={remediation.secondary}
        menu={remediation.menu}
      >
        {actionError && <Banner status="error" role="alert" title={actionError} />}

        {state.kind === "loading" && (
          <RegionSkeleton label="Loading remediation" rows={2} />
        )}

        {state.kind === "error" && (
          <PageFailure
            kind="load"
            title="Could not load remediation task"
            description="The remediation task could not be retrieved. Try again."
            onRetry={remediation.reload}
          />
        )}

        {state.kind === "ready" && task === null && (
          <EmptyState
            isCompact
            title="No remediation task yet"
            description={canAssign && !isResolved
              ? "Assign a remediation task to track the fix document and verification."
              : "No remediation task has been opened for this finding."}
            headingLevel={3}
          />
        )}

        {task && (
          <ContentStack>
            {blockedBySod && (
              <Text color="secondary">
                You recorded this fix, so another member with program management verifies it.
              </Text>
            )}

            <Facts placement="page">
              <MetadataListItem label="Status">
                {isOpen && sentBackAt ? (
                  <TightStack>
                    <RemediationStatusText status={task.status} />
                    <Text type="supporting" color="secondary">Fix sent back <DateText value={sentBackAt} /></Text>
                  </TightStack>
                ) : (
                  <RemediationStatusText status={task.status} />
                )}
              </MetadataListItem>
              {isOpen && (
                <MetadataListItem label="Owner">
                  <TightStack>
                    <Person person={task.owner} operator={!task.unowned} />
                    {task.unowned && task.owner && <LifecycleText kind="remediation" state="needs_owner" />}
                  </TightStack>
                </MetadataListItem>
              )}
              {!isOpen && task.fixedAt && (
                <MetadataListItem label="Fixed by">
                  <TaskActor person={task.fixedBy} at={task.fixedAt} />
                </MetadataListItem>
              )}
              {task.fixDocument && (
                <MetadataListItem label="Fix document">
                  <FixDocumentFact document={task.fixDocument} access={access} />
                </MetadataListItem>
              )}
              {!isVerified && (
                <MetadataListItem label="Due">
                  <TightStack>
                    <DueText date={task.dueOn} state={task.overdue ? "overdue" : "none"} />
                    {task.dueReason && task.defaultDueOn && (
                      <Text type="supporting" color="secondary">
                        Default <DateText value={task.defaultDueOn} />. {task.dueReason}
                      </Text>
                    )}
                  </TightStack>
                </MetadataListItem>
              )}
              {isOpen && task.severity && (
                <MetadataListItem label="Severity">
                  <Text>{SEVERITY_LABEL[task.severity]}</Text>
                </MetadataListItem>
              )}
              {isVerified && (
                <MetadataListItem label="Verified by">
                  <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />
                </MetadataListItem>
              )}
            </Facts>

            {task.history.length > 0 && (
              <>
                <Divider />
                <Region title="Task history" headingId="finding-remediation-history-heading" level={3}>
                  <RemediationHistoryList
                    history={task.history}
                    access={access}
                    ariaLabelledBy="finding-remediation-history-heading"
                    showDueReason
                    assignedLabel="Remediation assigned"
                  />
                </Region>
              </>
            )}
          </ContentStack>
        )}
      </Region>
    </ContentStack>
  );
}
