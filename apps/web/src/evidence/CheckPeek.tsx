import { evidenceText } from "./messages";
import { testTitle } from "../i18n/testTitles";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import AssignTaskDrawer from "../connector-remediation/AssignTaskDrawer";
import type { RemediationTask } from "../connector-remediation/transport";
import { ownTaskFirst, changesOwnerOnly, useConnectorRemediation, type Assignment } from "../connector-remediation/useConnectorRemediation";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { providerDisplay } from "../connectors/providerDisplay";
import { PeekBand, PeekDetails } from "../ui/overlay/ResultCard";
import { failureFix } from "../test-catalog/PeekGuidance";
import { ResultPeek, summarySentence } from "../test-catalog/ResultPeek";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { CheckSourceFacts, checkSubjectText } from "./CheckSourceFacts";
import { checkDetailQuery, CheckScopeError } from "./checkFinding";
import { CompactObservations } from "./CompactObservations";
import { PeekNotFound } from "../ui/states";

export type CheckPeekProps = {
  access: WorkspaceAccess;
  checkId: string;
  openHref: string;
  fallbackTitle?: string;
  fallbackSubtitle?: string;
  originLabel?: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  /** The row the peek opened from already shows the check's subject and when it ran, so the peek does not say them again. */
  omitRowFacts?: boolean;
  onAccessError?: (error?: ApiError) => void;
  onAssigned?: (message: string) => void;
  onClose: () => void;
};

const NOOP = () => undefined;

/** Whether a summary names the subject in full, as its own words (a multi-word name such as "Google Workspace C03jpfpcm"). */
function namesSubject(description: string | null | undefined, subject: string): boolean {
  if (!description || !/\s/.test(subject.trim())) return false;
  const escaped = subject.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(^|[^\\p{L}\\p{N}])${escaped}($|[^\\p{L}\\p{N}])`, "u").test(description);
}

/**
 * Non-modal side peek for inspecting an automated check from Home or My work without leaving the
 * work list. Leaves the list only when the reader clicks `Open full record`, or assigns a
 * remediation owner in place via `AssignTaskDrawer` when eligible and unowned.
 */
export default function CheckPeek({
  access,
  checkId,
  openHref,
  fallbackTitle,
  fallbackSubtitle,
  originLabel,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  omitRowFacts = false,
  onAccessError,
  onAssigned,
  onClose,
}: CheckPeekProps) {
  const { t } = useTranslation("evidence-connectors");
  const [assignOpen, setAssignOpen] = useState(false);

  useEffect(() => {
    setAssignOpen(false);
  }, [checkId]);

  const query = useQuery(checkDetailQuery(access, checkId));

  const notFound = query.isError && isNotFoundError(query.error);
  const unavailable = notFound
    || (query.isError && (query.error instanceof CheckScopeError || isAuthError(query.error)));
  const failed = query.isError && !unavailable;
  const check = !unavailable ? query.data : undefined;
  const fix = failureFix(check?.howToFix);
  const loadFailed = failed && !check;
  const refreshFailed = failed && Boolean(check);
  const loading = query.isPending && !check;

  const recorded = check?.title ?? fallbackTitle;
  const title = recorded !== undefined ? testTitle(recorded)
    : (loading ? t("evidence.loadingCheck") : loadFailed ? t("evidence.couldNotLoadCheck") : t("evidence.check"));
  // A summary that already names the subject (Google Workspace's) is not followed by the same name under the title.
  const subtitle = omitRowFacts ? undefined : check
    ? (!check.selfReported && namesSubject(check.description, check.repository)
      ? undefined
      : checkSubjectText({ repository: check.repository, selfReported: check.selfReported }))
    : fallbackSubtitle;

  const mayAssignRemediation = Boolean(
    check?.status === "failed"
    && check.source
    && access.role === "operator"
    && access.workspaceId !== "demo"
    && reachesSection(access, "assignRemediation"),
  );
  const remediation = useConnectorRemediation({
    access,
    checkId,
    onAccessChange: onAccessError ?? NOOP,
    enabled: mayAssignRemediation,
    showToast: !onAssigned,
  });

  const isClosed = (status: RemediationTask["status"]) =>
    status === "verified" || status === "closed_without_proof";
  const tasks = remediation.state.phase === "ready" ? remediation.state.tasks : undefined;
  const activeTask = tasks ? ownTaskFirst(tasks, check?.id).find((item) => !isClosed(item.status)) ?? tasks[0] ?? null : undefined;
  const failedAgain = Boolean(
    check
    && ((activeTask?.status === "verified" && activeTask.proofCheckedAt !== null
      && Date.parse(check.checkedAt) > Date.parse(activeTask.proofCheckedAt))
      || ((activeTask?.status === "closed_without_proof"
        || (activeTask?.status === "verified" && activeTask.proofCheckedAt === null))
        && activeTask.verifiedAt !== null
        && activeTask.checkId !== check.id
        && Date.parse(check.checkedAt) > Date.parse(activeTask.verifiedAt))),
  );
  // The result card already shows a one-sentence description word for word, so the description only follows when it says more.
  const repeatsResult = check?.status === "failed" && !check.finding && !!check.description
    && summarySentence(check)?.trim() === check.description.trim();
  const needsOwner = Boolean(mayAssignRemediation && !check?.outOfScope && tasks !== undefined && (activeTask === null || failedAgain));
  const canAssignNow = needsOwner && Boolean(remediation.takesTask);

  async function handleAssign(choice: Assignment) {
    const failure = await remediation.assign(choice);
    if (!failure) {
      setAssignOpen(false);
      onAssigned?.(changesOwnerOnly(choice) ? t("security-operations:remediation.ownerChanged") : evidenceText("evidence.ownerAssigned"));
    }
    return failure;
  }

  const provider = omitRowFacts ? check?.source?.provider : undefined;
  const Section = omitRowFacts ? PeekBand : PeekBlock;
  const footer = check ? (
    <OriginScope origin={originLabel}>
      <>
        <Button label={t("evidence.openFullRecord")} variant="secondary" href={openHref} />
        {canAssignNow && (
          <Button label={t("evidence.assignOwner")} variant="primary" onClick={() => setAssignOpen(true)} />
        )}
      </>
    </OriginScope>
  ) : undefined;

  return (
    <>
      <PeekPanel
        title={title}
        mark={provider ? { kind: "connector", id: provider } : undefined}
        subtitle={provider ? providerDisplay[provider].label : subtitle}
        status={check && !omitRowFacts ? <CheckResultBadge result={check.status} /> : undefined}
        isOpen={!assignOpen}
        wholeTimes
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={focusKey}
        footer={footer}
      >
      {loading ? (
        <PeekSkeleton label={t("evidence.loadingCheck")} />
      ) : loadFailed ? (
        <PageFailure
          kind="load"
          title={t("evidence.couldNotLoadTheCheck")}
          isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()}
        />
      ) : notFound ? (
        <PeekNotFound title={t("evidence.checkNotFound")} description={t("evidence.itMayNotExistInThisWorkspace")} />
      ) : unavailable || !check ? (
        <PageFailure
          kind="denied"
          title={t("evidence.checkUnavailable")}
          description={t("evidence.yourAccessToThisWorkspaceChangedWhile")}
          action={onAccessError ? <Button label={t("evidence.recheckAccess")} variant="secondary" onClick={() => onAccessError()} /> : undefined}
        />
      ) : (
        <>
          {omitRowFacts && <ResultPeek access={access} result={check.status} check={check} openHref={openHref} hasPrimaryAction={canAssignNow} />}
          {fix && <PeekBand title={t("security-operations:tests.peekHowToFix")}><WrittenText>{fix}</WrittenText></PeekBand>}
          <ContentStack>
            {refreshFailed && (
              <PageFailure
                kind="refresh"
                title={t("evidence.couldNotRefreshTheCheck")}
                description={query.dataUpdatedAt > 0 ? undefined : t("evidence.showingTheLastLoadedCheck")}
                loadedAt={query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined}
                isRetrying={query.isRefetching}
                onRetry={() => void query.refetch()}
              />
            )}
            <OriginScope origin={originLabel}>
              {omitRowFacts ? (check.source || check.selfReported) && (
                <PeekBand title={t("shell-home:shell.properties")}>
                  <Facts placement="stack">
                    <CheckSourceFacts check={check} access={access} omitSubject />
                  </Facts>
                </PeekBand>
              ) : (
                <Facts placement="peek">
                  <CheckSourceFacts check={check} access={access} omitSubject />
                  <MetadataListItem label={t("evidence.checked")}>
                    <DateText value={check.checkedAt} withTime />
                  </MetadataListItem>
                </Facts>
              )}
            </OriginScope>
          </ContentStack>

          {/* The summary is this run's finding; the test's fixed rule is on the test page, so the peek does not repeat it. */}
          {check.description && (omitRowFacts ? !repeatsResult && (
            <PeekDetails title={t("evidence.peekDescription")}>
              <WrittenText>{check.description}</WrittenText>
            </PeekDetails>
          ) : (
            <PeekBlock isFramed>
              <WrittenText>{check.description}</WrittenText>
            </PeekBlock>
          ))}

          {needsOwner && check.status === "failed" && remediation.takesTask === false && (
            <Section title={t("connectors.remediation")}>
              <Text color="secondary">{t("connectors.takesNoTaskReason")}</Text>
            </Section>
          )}

          <Section title={t("evidence.observations")}>
            {check.observations.length > 0 ? (
              <CompactObservations observations={check.observations} checkedAt={check.checkedAt} />
            ) : (
              <Text color="secondary">{t("evidence.noObservationsWereRecordedForThisCheck")}</Text>
            )}
          </Section>
        </>
      )}
      </PeekPanel>
      {mayAssignRemediation && (
        <AssignTaskDrawer
          isOpen={assignOpen}
          access={access}
          task={null}
          onClose={() => setAssignOpen(false)}
          onAssign={handleAssign}
          readOpenTask={remediation.readOpenTask}
          onOutdated={() => void remediation.reload()}
          loadDueDates={remediation.dueDates}
          onAccessChange={onAccessError ?? NOOP}
        />
      )}
    </>
  );
}
