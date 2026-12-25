import { useInfiniteQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { sameAccess, sessionScopeKey } from "../shared/access";
import { DateText } from "../ui/DateText";
import { RecordPicker } from "../ui/pickers/RecordPicker";
import { assuranceLabel, isAuditTypeStated } from "./assurance";
import { EngagementLifecycleState } from "./EngagementStates";
import { dayBefore } from "./helpers";
import { listAuditEngagements } from "./transport";

export function EngagementPicker({ access, selected, onChange }: {
  access: WorkspaceAccess;
  selected?: string | null;
  onChange: (id: string | null) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const { t } = useTranslation();
  const [search, setSearch] = useState("");
  const query = useInfiniteQuery({
    queryKey: ["programme-engagements", ...sessionScopeKey(access), search],
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ pageParam, signal }) => {
      const page = await listAuditEngagements(pageParam, signal, { q: search });
      if (!sameAccess(access, page.access)) throw new Error(auditT("engagementSessionChanged"));
      return page;
    },
    getNextPageParam: (page) => page.nextAfter,
    retry: false,
  });
  const records = (query.data?.pages ?? []).flatMap((page) => page.engagements.map((entry) => ({
    key: entry.id,
    title: entry.title,
    kind: isAuditTypeStated(entry.assuranceType) ? assuranceLabel(entry.assuranceType) : "",
    result: <EngagementLifecycleState engagement={entry} />,
    date: entry.asOfOn ? <DateText value={entry.asOfOn} /> : (
      <><DateText value={entry.periodFrom} /> – <DateText value={dayBefore(entry.periodUntil)} /></>
    ),
  })));
  return (
    <RecordPicker
      label={t("programme.choices")}
      columns={{ record: t("programme.choices"), date: t("programme.period"), result: t("programme.status") }}
      records={records}
      selectedKeys={new Set(selected ? [selected] : [])}
      count={selected ? 1 : 0}
      isSingleChoice
      onToggle={(record, checked) => onChange(checked ? record.key : null)}
      onToggleAll={(rows, checked) => onChange(checked ? rows[0]?.key ?? null : null)}
      search={search}
      onSearch={(value) => { onChange(null); setSearch(value); }}
      liveSearch
      searchLabel={t("programme.search")}
      loading={query.isPending}
      error={query.isError ? t("programme.choicesError") : undefined}
      onRetry={() => void query.refetch()}
      hasMore={query.hasNextPage}
      loadingMore={query.isFetchingNextPage}
      onLoadMore={() => void query.fetchNextPage()}
      emptyText={t("programme.none")}
      noMatchText={t("programme.noMatch")}
    />
  );
}
