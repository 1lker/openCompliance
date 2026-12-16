import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Divider } from "@astryxdesign/core/Divider";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { SEVERITY_LABEL } from "../connector-remediation/AssignTaskDrawer";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { RemediationHistoryList } from "../remediation/RemediationHistoryList";
import { DateText } from "../ui/DateText";
import { ContentStack, EmptyState, Facts, PageFailure, Region, TightStack } from "../ui/layout";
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
  const { t } = useTranslation("audit-review");
  const { state, task, blockedBySod, isOpen, isVerified, sentBackAt, canAssign, isResolved, actionError } = remediation;

  return (
    <ContentStack>
      <Region
        title={t("remediation")}
        actions={remediation.secondary}
        menu={remediation.menu}
      >
        {actionError && <Banner status="error" role="alert" title={actionError} />}

        {state.kind === "loading" && (
          <RegionSkeleton label={t("loadingRemediation")} rows={2} />
        )}

        {state.kind === "error" && (
          <PageFailure
            kind="load"
            title={t("couldNotLoadRemediationTask")}
            description={t("theRemediationTaskCouldNotBeRetrievedTry")}
            onRetry={remediation.reload}
          />
        )}

        {state.kind === "ready" && task === null && (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={canAssign && !isResolved
              ? t("assignARemediationTaskToTrackTheFix")
              : t("noRemediationTaskHasBeenOpenedForThis")}
          >
            {t("noRemediationTaskYet")}
          </EmptyState>
        )}

        {task && (
          <ContentStack>
            {blockedBySod && (
              <Text color="secondary">
                {t("anotherVerifier")}
              </Text>
            )}

            <Facts placement="page">
              <MetadataListItem label={t("status")}>
                {isOpen && sentBackAt ? (
                  <TightStack>
                    <RemediationStatusText status={task.status} />
                    <Text type="supporting" color="secondary"><Trans ns="audit-review" i18nKey="fixSentBack" components={{ date: <DateText value={sentBackAt} /> }} /></Text>
                  </TightStack>
                ) : (
                  <RemediationStatusText status={task.status} />
                )}
              </MetadataListItem>
              {isOpen && (
                <MetadataListItem label={t("owner")}>
                  <TightStack>
                    <Person person={task.owner} operator={!task.unowned} />
                    {task.unowned && task.owner && <LifecycleText kind="remediation" state="needs_owner" />}
                  </TightStack>
                </MetadataListItem>
              )}
              {!isOpen && task.fixedAt && (
                <MetadataListItem label={t("fixedBy")}>
                  <TaskActor person={task.fixedBy} at={task.fixedAt} />
                </MetadataListItem>
              )}
              {task.fixDocument && (
                <MetadataListItem label={t("fixDocument")}>
                  <FixDocumentFact document={task.fixDocument} access={access} />
                </MetadataListItem>
              )}
              {!isVerified && (
                <MetadataListItem label={t("due")}>
                  <TightStack>
                    <DueText date={task.dueOn} state={task.overdue ? "overdue" : "none"} />
                    {task.dueReason && task.defaultDueOn && (
                      <Text type="supporting" color="secondary">
                        <Trans ns="audit-review" i18nKey="defaultDue" values={{ reason: task.dueReason }}
                          components={{ date: <DateText value={task.defaultDueOn} /> }} />
                      </Text>
                    )}
                  </TightStack>
                </MetadataListItem>
              )}
              {isOpen && task.severity && (
                <MetadataListItem label={t("severity")}>
                  <Text>{SEVERITY_LABEL[task.severity]}</Text>
                </MetadataListItem>
              )}
              {isVerified && (
                <MetadataListItem label={t("verifiedBy")}>
                  <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />
                </MetadataListItem>
              )}
            </Facts>

            {task.history.length > 0 && (
              <>
                <Divider />
                <Region title={t("taskHistory")} headingId="finding-remediation-history-heading" level={3}>
                  <RemediationHistoryList
                    history={task.history}
                    access={access}
                    ariaLabelledBy="finding-remediation-history-heading"
                    showDueReason
                    assignedLabel={t("remediationAssigned")}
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
