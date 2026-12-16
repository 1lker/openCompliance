import { evidenceText } from "./messages";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { loadCheckDetail, type ApiError, type WorkspaceAccess } from "../api";
import AssignTaskDrawer from "../connector-remediation/AssignTaskDrawer";
import type { RemediationTask } from "../connector-remediation/transport";
import { useConnectorRemediation, type Assignment } from "../connector-remediation/useConnectorRemediation";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure, Rows, TightStack } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { CheckSourceFacts, checkSubjectText } from "./CheckSourceFacts";
import { ObservationDetailText } from "./ObservationDetailText";

class CheckScopeError extends Error {
  constructor() {
    super("Check response does not match the signed-in workspace scope");
    this.name = "CheckScopeError";
  }
}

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
  onAccessError?: (error?: ApiError) => void;
  onAssigned?: (message: string) => void;
  onClose: () => void;
};

const NOOP = () => undefined;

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
  onAccessError,
  onAssigned,
  onClose,
}: CheckPeekProps) {
  const { t } = useTranslation("evidence-connectors");
  const [assignOpen, setAssignOpen] = useState(false);

  useEffect(() => {
    setAssignOpen(false);
  }, [checkId]);

  const query = useQuery({
    queryKey: ["check-detail", ...sessionScopeKey(access), checkId],
    queryFn: async ({ signal }) => {
      const detail = await loadCheckDetail(checkId, withRequestTimeout(signal));
      if (detail.access != null && !sameMemberScope(detail.access, access)) {
        throw new CheckScopeError();
      }
      return detail.check;
    },
    retry: false,
  });

  const notFound = query.isError && isNotFoundError(query.error);
  const unavailable = notFound
    || (query.isError && (query.error instanceof CheckScopeError || isAuthError(query.error)));
  const failed = query.isError && !unavailable;
  const check = !unavailable ? query.data : undefined;
  const loadFailed = failed && !check;
  const refreshFailed = failed && Boolean(check);
  const loading = query.isPending && !check;

  const title = check?.title
    ?? fallbackTitle
    ?? (loading ? t("evidence.loadingCheck") : loadFailed ? t("evidence.couldNotLoadCheck") : t("evidence.check"));
  const subtitle = check
    ? checkSubjectText({ repository: check.repository, selfReported: check.selfReported })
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
  const activeTask = tasks ? tasks.find((item) => !isClosed(item.status)) ?? tasks[0] ?? null : undefined;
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
  const canAssignNow = Boolean(mayAssignRemediation && tasks !== undefined && (activeTask === null || failedAgain));

  async function handleAssign(choice: Assignment) {
    const failure = await remediation.assign(choice);
    if (!failure) {
      setAssignOpen(false);
      onAssigned?.(evidenceText("evidence.ownerAssigned"));
    }
    return failure;
  }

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
        subtitle={subtitle}
        status={check ? <CheckResultBadge result={check.status} /> : undefined}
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
        <EmptyState
          isCompact
          headingLevel={3}
          title={t("evidence.checkNotFound")}
          description={t("evidence.itMayNotExistInThisWorkspace")}
        />
      ) : unavailable || !check ? (
        <PageFailure
          kind="denied"
          title={t("evidence.checkUnavailable")}
          description={t("evidence.yourAccessToThisWorkspaceChangedWhile")}
          action={onAccessError ? <Button label={t("evidence.recheckAccess")} variant="secondary" onClick={() => onAccessError()} /> : undefined}
        />
      ) : (
        <>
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
              <Facts placement="peek">
                <CheckSourceFacts check={check} access={access} omitSubject />
                <MetadataListItem label={t("evidence.checked")}>
                  <DateText value={check.checkedAt} withTime />
                </MetadataListItem>
              </Facts>
            </OriginScope>
          </ContentStack>

          {check.description && (
            <PeekBlock title={t("evidence.summary")}>
              <WrittenText>{check.description}</WrittenText>
            </PeekBlock>
          )}

          <PeekBlock title={t("evidence.rule")}>
            <WrittenText>{check.rule}</WrittenText>
          </PeekBlock>

          <PeekBlock title={t("evidence.observations")}>
            {check.observations.length > 0 ? (
              <Rows kind="log" listStyle="decimal" aria-label={t("evidence.observations")}>
                {check.observations.map((observation) => (
                  <ListItem
                    key={observation.id}
                    label={<Text type="label" weight="semibold">{observation.label}</Text>}
                    description={(
                      <TightStack as="span">
                        <Text type="supporting" color="secondary"><bdi>{observation.source}</bdi></Text>
                        <Text type="supporting" color="secondary" hasTabularNumbers>
                          <DateText value={observation.recordedAt} withTime />
                        </Text>
                        <ObservationDetailText detail={observation.detail} />
                      </TightStack>
                    )}
                  />
                ))}
              </Rows>
            ) : (
              <Text color="secondary">{t("evidence.noObservationsWereRecordedForThisCheck")}</Text>
            )}
          </PeekBlock>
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
          loadDueDates={remediation.dueDates}
          onAccessChange={onAccessError ?? NOOP}
        />
      )}
    </>
  );
}
