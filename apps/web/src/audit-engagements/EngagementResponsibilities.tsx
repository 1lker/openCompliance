import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { memberLabel } from "../members/memberText";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { EmptyState, ItemLines, PageFailure, Region, RegisterTable } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { auditEngagementKeys } from "./queries";
import {
  readEngagementResponsibilities,
  shareEngagementResponsibilities,
  unshareEngagementResponsibilities,
  type EngagementResponsibilities as View,
  type PeriodHolderChange,
  type PeriodResponsibility,
} from "./responsibilitiesTransport";
import { EngagementApiError } from "./types";

/**
 * The program responsibilities an engagement shows its audit team (DESIGN 4.3 register rows inside a `Region`): who
 * held each one on the period's last day, or today while the period runs, and every change of holder inside the
 * period. Read-only for everyone here: holders change in Settings, and the audit team takes no disposition on them.
 * A program manager shares them or stops sharing; a reviewer sees the region only once they are shared.
 */
export default function EngagementResponsibilities({
  access,
  engagementId,
  shared,
  canManage,
  onChanged,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  /** The engagement detail says the responsibilities are shared. */
  shared: boolean;
  /** The reader may share them and stop sharing: a program manager on an open engagement. */
  canManage: boolean;
  onChanged: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const key = auditEngagementKeys.responsibilities(access, engagementId);
  const [removing, setRemoving] = useState(false);
  const [problem, setProblem] = useState("");
  const query = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => readEngagementResponsibilities(access, engagementId, signal),
    enabled: shared,
  });

  function refused(failure: unknown, fallback: string) {
    if (isAuthError(failure)) return;
    if (failure instanceof ControlScopeError) onAuthFailure();
    else if (isNotFoundError(failure)) onEngagementMissing();
    else if (failure instanceof EngagementApiError && (failure.code === "engagement_completed" || failure.code === "engagement_revoked")) {
      setProblem(t("responsibilities.closed"));
    } else setProblem(fallback);
  }

  const share = useMutation({
    mutationFn: () => shareEngagementResponsibilities(access, engagementId),
    onSuccess: (view) => {
      queryClient.setQueryData<View>(key, view);
      setProblem("");
      toast.done(t("responsibilities.sharedToast"));
      onChanged();
    },
    onError: (failure) => refused(failure, t("responsibilities.shareFailed")),
  });
  const unshare = useMutation({
    mutationFn: () => unshareEngagementResponsibilities(engagementId),
    onSuccess: () => {
      queryClient.removeQueries({ queryKey: key, exact: true });
      setRemoving(false);
      setProblem("");
      toast.done(t("responsibilities.removedToast"));
      onChanged();
    },
    onError: (failure) => refused(failure, t("responsibilities.removeFailed")),
  });

  const queryError = query.error;
  useEffect(() => {
    if (!queryError) return;
    if (queryError instanceof ControlScopeError) onAuthFailure();
    else if (isNotFoundError(queryError)) onEngagementMissing();
  }, [queryError, onAuthFailure, onEngagementMissing]);

  const title = t("responsibilities.title");
  if (!shared) {
    if (!canManage) return null;
    return (
      <Region title={title} headingId="engagement-responsibilities-heading" level={2}>
        <EmptyState
          variant="first-use"
          placement="region"
          headingLevel={3}
          hint={problem || t("responsibilities.notSharedHint")}
          action={(
            <Button
              label={t("responsibilities.share")}
              variant="secondary"
              isLoading={share.isPending}
              onClick={() => share.mutate()}
            />
          )}
        >
          {t("responsibilities.notShared")}
        </EmptyState>
      </Region>
    );
  }

  const view = query.data;
  const holder = (entry: PeriodResponsibility) => (
    <Person person={entry.holder} inline emptyLabel={t("responsibilities.noHolder")} />
  );
  const identity = (entry: PeriodResponsibility) => (
    <ItemLines
      lead={<WrittenText weight="semibold"><bdi>{entry.name}</bdi></WrittenText>}
      supporting={<Text type="supporting" color="secondary">{entry.description}</Text>}
    />
  );
  const since = (entry: PeriodResponsibility) => (
    entry.heldSince ? <DateText value={entry.heldSince} /> : <Text color="secondary">—</Text>
  );
  const holderHeader = view ? t("responsibilities.holderOn", { date: formatDate(view.asOf) }) : t("responsibilities.holder");
  const columns: TableColumn<PeriodResponsibility>[] = [
    { key: "name", header: t("responsibilities.responsibility"), width: proportional(3, { minWidth: 0 }), renderCell: identity },
    { key: "holder", header: holderHeader, width: proportional(1.6, { minWidth: 0 }), renderCell: holder },
    { key: "since", header: t("responsibilities.since"), width: proportional(1, { minWidth: 0 }), renderCell: since },
  ];
  const narrowColumns: TableColumn<PeriodResponsibility>[] = [{
    key: "name",
    header: t("responsibilities.responsibility"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (entry) => (
      <ItemLines
        lead={<WrittenText weight="semibold"><bdi>{entry.name}</bdi></WrittenText>}
        supporting={(
          <Text type="supporting" color="secondary">
            {entry.holder ? memberLabel(entry.holder) : t("responsibilities.noHolder")}
            {entry.heldSince && <> · {t("responsibilities.sinceDate", { date: formatDate(entry.heldSince) })}</>}
          </Text>
        )}
      />
    ),
  }];

  const changeText = (change: PeriodHolderChange) => {
    if (change.holder && change.previousHolder) {
      return t("responsibilities.tookOver", { name: memberLabel(change.holder), previous: memberLabel(change.previousHolder) });
    }
    if (change.holder) return t("responsibilities.named", { name: memberLabel(change.holder) });
    return change.previousHolder
      ? t("responsibilities.left", { name: memberLabel(change.previousHolder) })
      : t("responsibilities.leftEmpty");
  };
  const changeColumns: TableColumn<PeriodHolderChange>[] = [
    { key: "when", header: t("responsibilities.when"), width: proportional(1.3, { minWidth: 0 }), renderCell: (change) => <DateText value={change.changedAt} withTime /> },
    { key: "responsibility", header: t("responsibilities.responsibility"), width: proportional(1.2, { minWidth: 0 }), renderCell: (change) => <WrittenText><bdi>{change.name}</bdi></WrittenText> },
    { key: "change", header: t("responsibilities.change"), width: proportional(2.4, { minWidth: 0 }), renderCell: (change) => <WrittenText>{changeText(change)}</WrittenText> },
  ];
  const changeNarrow: TableColumn<PeriodHolderChange>[] = [{
    key: "change",
    header: t("responsibilities.change"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (change) => (
      <ItemLines
        lead={<WrittenText>{changeText(change)}</WrittenText>}
        supporting={(
          <Text type="supporting" color="secondary">
            <bdi>{change.name}</bdi> · <DateText value={change.changedAt} withTime />
          </Text>
        )}
      />
    ),
  }];

  const menu = canManage ? (
    <MoreMenu
      label={t("responsibilities.more")}
      alignment="end"
      items={[{
        label: t("responsibilities.stopSharing"),
        variant: "destructive",
        onClick: () => { setProblem(""); setRemoving(true); },
      }]}
    />
  ) : undefined;

  return (
    <Region title={title} headingId="engagement-responsibilities-heading" level={2} menu={menu} aria-busy={query.isFetching}>
      {!view && query.isPending ? (
        <PeekSkeleton label={t("responsibilities.loading")} />
      ) : !view ? (
        <PageFailure
          kind="load"
          title={t("responsibilities.loadFailed")}
          isRetrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      ) : (
        <>
          <RegisterTable
            kind="records"
            aria-label={title}
            data={view.responsibilities}
            idKey="key"
            verticalAlign="middle"
            columns={columns}
            narrowColumns={narrowColumns}
          />
          <Region title={t("responsibilities.changes")} level={3}>
            {view.changes.length > 0 ? (
              <RegisterTable
                kind="log"
                aria-label={t("responsibilities.changes")}
                data={view.changes}
                idKey={(change) => `${change.key}:${change.changedAt}`}
                columns={changeColumns}
                narrowColumns={changeNarrow}
              />
            ) : (
              <EmptyState variant="first-use" placement="region" headingLevel={4}>
                {t("responsibilities.noChanges", { from: formatDate(view.periodFrom), until: formatDate(view.asOf) })}
              </EmptyState>
            )}
          </Region>
        </>
      )}
      <OverlayPresence value={removing}>
        <ConfirmDialog
          isOpen
          onClose={() => { if (!unshare.isPending) { setRemoving(false); setProblem(""); } }}
          title={t("responsibilities.stopTitle")}
          description={t("responsibilities.stopHint")}
          error={problem || undefined}
          actionLabel={t("responsibilities.stopSharing")}
          actionVariant="destructive"
          cancelLabel={t("cancel")}
          isBusy={unshare.isPending}
          onConfirm={() => unshare.mutate()}
        />
      </OverlayPresence>
    </Region>
  );
}
