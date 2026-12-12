import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { loadCheckDetail, type WorkspaceAccess } from "../api";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { CheckSourceFacts, checkSubjectText } from "./CheckSourceFacts";
import { observationDetail } from "./observationDetail";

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
  onClose: () => void;
};

/**
 * Non-modal side peek for inspecting an automated check from Home or My work without leaving the
 * work list. Leaves the list only when the reader clicks `Open full record`.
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
  onClose,
}: CheckPeekProps) {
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

  const unavailable = query.isError
    && (query.error instanceof CheckScopeError || isNotFoundError(query.error) || isAuthError(query.error));
  const failed = query.isError && !unavailable;
  const check = !unavailable ? query.data : undefined;
  const loadFailed = failed && !check;
  const refreshFailed = failed && Boolean(check);
  const loading = query.isPending && !check;

  const title = check?.title
    ?? fallbackTitle
    ?? (loading ? "Loading check" : loadFailed ? "Could not load check" : "Check unavailable");
  const subtitle = check
    ? checkSubjectText({ repository: check.repository, selfReported: check.selfReported })
    : fallbackSubtitle;

  const canAssignRemediation = Boolean(
    check?.status === "failed"
    && access.role === "operator"
    && reachesSection(access, "assignRemediation"),
  );
  const canProposeException = Boolean(
    check?.status === "failed"
    && access.role === "operator"
    && access.workspaceId !== "demo"
    && reachesSection(access, "proposeException"),
  );
  const primaryActionLabel = canAssignRemediation
    ? "Assign owner"
    : canProposeException
      ? "Propose exception"
      : undefined;

  const footer = check ? (
    <OriginScope origin={originLabel}>
      <>
        <Button label="Open full record" variant="secondary" href={openHref} />
        {primaryActionLabel && (
          <Button label={primaryActionLabel} variant="primary" href={openHref} />
        )}
      </>
    </OriginScope>
  ) : undefined;

  return (
    <PeekPanel
      title={title}
      subtitle={subtitle}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={footer}
    >
      {loading ? (
        <PeekSkeleton label="Loading check" />
      ) : loadFailed ? (
        <PageFailure
          kind="load"
          title="Could not load the check"
          isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()}
        />
      ) : unavailable || !check ? (
        <PageFailure
          kind="denied"
          title="Check unavailable"
          description="It may not exist in this workspace, or you may not have access to it."
        />
      ) : (
        <>
          <ContentStack>
            {refreshFailed && (
              <PageFailure
                kind="refresh"
                title="Could not refresh the check"
                description={query.dataUpdatedAt > 0 ? undefined : "Showing the last loaded check."}
                loadedAt={query.dataUpdatedAt > 0 ? query.dataUpdatedAt : undefined}
                isRetrying={query.isRefetching}
                onRetry={() => void query.refetch()}
              />
            )}
            <InlineRow>
              <CheckResultBadge result={check.status} />
            </InlineRow>
            {check.description && <WrittenText>{check.description}</WrittenText>}
            <OriginScope origin={originLabel}>
              <Facts placement="peek">
                <CheckSourceFacts check={check} access={access} omitSubject />
                <MetadataListItem label="Checked">
                  <DateText value={check.checkedAt} withTime />
                </MetadataListItem>
              </Facts>
            </OriginScope>
          </ContentStack>

          <PeekBlock title="Rule">
            <WrittenText>{check.rule}</WrittenText>
          </PeekBlock>

          <PeekBlock title="Observations">
            {check.observations.length > 0 ? (
              <Rows kind="log" listStyle="decimal" aria-label="Observations">
                {check.observations.map((observation) => (
                  <ListItem
                    key={observation.id}
                    label={<Text type="label" weight="semibold">{observation.label}</Text>}
                    description={(
                      <TightStack as="span">
                        <InlineFacts
                          items={[
                            <bdi key="source">{observation.source}</bdi>,
                            <DateText key="recorded" value={observation.recordedAt} withTime />,
                          ]}
                        />
                        <WrittenText>{observationDetail(observation.detail)}</WrittenText>
                      </TightStack>
                    )}
                  />
                ))}
              </Rows>
            ) : (
              <Text color="secondary">No observations were recorded for this check.</Text>
            )}
          </PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
