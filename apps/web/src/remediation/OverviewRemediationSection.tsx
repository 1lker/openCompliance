import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { isConnectorProvider, type ApiError, type WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { HOME_PREVIEW_LIMIT, LoadedAt, metaLine, useHomeRead } from "../home/homeReads";
import { nonconformityHref } from "../internal-audits/route";
import { workspaceHref } from "../routes/paths";
import { scopedControlHref } from "../scoped-control-evidence/transport";
import { sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { InlineFacts, InlineRow, Region, Rows, TightStack } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { Mark } from "../ui/marks/Mark";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { isRoleRestricted } from "../workspace-session/selectors";
import RemediationTaskDrawer from "./RemediationTaskDrawer";
import { listWorkspaceRemediationTasks, type RemediationTaskRecord } from "./remediationTransport";
import type { RemediationCheckRef } from "./types";

const HEADING_ID = "active-remediations-heading";

function providerLabel(provider: string | null | undefined): string | undefined {
  if (!provider) return undefined;
  return isConnectorProvider(provider) ? providerDisplay[provider].label : provider;
}

export interface OverviewRemediationSectionProps {
  access: WorkspaceAccess;
  checks?: readonly RemediationCheckRef[];
  onAccessChange: (error?: ApiError) => void;
}

/**
 * Unified Home preview of active remediation tasks across every connector and finding source.
 * Shares Home's single `HomeReadsBanner` on failure and opens any task in `RemediationTaskDrawer`.
 */
export function OverviewRemediationSection({
  access,
  onAccessChange,
}: OverviewRemediationSectionProps) {
  const toast = useActionToast();
  const [openedTaskId, setOpenedTaskId] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["home-remediations", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => listWorkspaceRemediationTasks(access, withRequestTimeout(signal)),
    retry: false,
  });

  const refused = isAuthError(query.error) ? query.error : undefined;
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);

  const unavailable = (query.isSuccess && query.data === null)
    || isAuthError(query.error)
    || isNotFoundError(query.error);
  const failed = !unavailable && query.isError;
  const page = unavailable ? undefined : (query.data ?? undefined);
  const tasks: RemediationTaskRecord[] | undefined = page?.tasks;
  const hasMore = page?.hasMore ?? false;
  const loadedAt = !unavailable && query.dataUpdatedAt > 0
    ? new Date(query.dataUpdatedAt).toISOString()
    : undefined;
  const { refetch } = query;
  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);

  useHomeRead("remediations", { failed, hasResult: tasks !== undefined, retry });

  if (unavailable) return null;

  const openTasks = tasks
    ? tasks.filter((task) => task.status === "open" || task.status === "fixed")
    : [];
  const preview = openTasks.slice(0, HOME_PREVIEW_LIMIT);
  const openCountLabel = openTasks.length > 0
    ? (hasMore
      ? `${openTasks.length}+ open tasks`
      : openTasks.length === 1
        ? "1 open task"
        : `${openTasks.length} open tasks`)
    : undefined;
  const viewAllHref = !isRoleRestricted(access, "my-work")
    ? workspaceHref("my-work", { scope: "everyone", kind: "remediation_task" })
    : undefined;

  return (
    <Region
      title="Fixes in progress"
      headingId={HEADING_ID}
      isFocusTarget
      meta={tasks !== undefined && metaLine([
        openCountLabel,
        failed && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={viewAllHref ? <Link href={viewAllHref} hasUnderline>View all</Link> : undefined}
    >
      {tasks === undefined ? (
        failed ? (
          <Text color="secondary">Not available</Text>
        ) : (
          <RegionSkeleton label="Loading fixes in progress" rows={2} />
        )
      ) : preview.length === 0 ? (
        <Text as="p" color="secondary">
          No open remediation tasks. Assigned fixes for failed checks and findings appear here.
        </Text>
      ) : (
        <Rows kind="records" aria-labelledby={HEADING_ID}>
          {preview.map((task) => {
            const source = providerLabel(task.provider);
            const directHref = task.sourceKind === "nonconformity"
              && task.sourceId
              && !isRoleRestricted(access, "internal-audits")
              ? { href: nonconformityHref(task.sourceId), label: "Open nonconformity" }
              : task.sourceKind === "control_review"
                && task.controlReview
                && !isRoleRestricted(access, "controls")
                ? {
                  href: scopedControlHref(task.controlReview.controlId, task.controlReview.controlRevision),
                  label: "Open control",
                }
                : null;
            return (
              <ListItem
                key={task.id}
                align="first-line"
                label={(
                  <InlineRow>
                    {task.provider ? (
                      <Mark kind="connector" id={task.provider}>
                        <Text weight="semibold">{task.title}</Text>
                      </Mark>
                    ) : (
                      <Text weight="semibold">{task.title}</Text>
                    )}
                    <RemediationStatusText status={task.status} />
                  </InlineRow>
                )}
                description={(
                  <TightStack as="span">
                    <InlineFacts
                      items={[
                        <Person key="owner" person={task.unowned ? null : task.owner} inline size="supporting" />,
                        task.dueOn && <DueText key="due" date={task.dueOn} state={task.overdue ? "overdue" : "none"} />,
                        source,
                      ]}
                    />
                  </TightStack>
                )}
                endContent={directHref ? (
                  <OriginScope origin="Home">
                    <Button
                      label={directHref.label}
                      aria-label={`${directHref.label} ${task.title}`}
                      variant="secondary"
                      href={directHref.href}
                    />
                  </OriginScope>
                ) : (
                  <Button
                    label="Open task"
                    aria-label={`Open task ${task.title}`}
                    variant="secondary"
                    onClick={() => setOpenedTaskId(task.id)}
                  />
                )}
              />
            );
          })}
        </Rows>
      )}
      <OverlayPresence value={openedTaskId}>
        {(taskId) => (
          <RemediationTaskDrawer
            access={access}
            taskId={taskId}
            originLabel="Home"
            onClose={() => setOpenedTaskId(null)}
            onAccessError={(failure) => {
              setOpenedTaskId(null);
              if (isAuthError(failure)) onAccessChange(failure);
            }}
            onFixed={(message) => {
              setOpenedTaskId(null);
              toast.done(message);
              void refetch();
            }}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
