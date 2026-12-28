import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { RetryButton } from "../privacy/PrivacyFeedback";
import { PrivacyListTabs } from "../privacy/PrivacyShell";
import { workspaceHref } from "../routes/paths";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ApiError } from "../shared/apiError";
import { Person } from "../ui/Person";
import { useIsNarrow } from "../ui/breakpoints";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { Page, PageFailure, RegisterTable, RowSummary, Region, TightStack, TextLink } from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { EmptyState, Pager, RecordNotFound } from "../ui/states";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { ApproveButton } from "./ApproveButton";
import AssessmentForm from "./AssessmentForm";
import { AssessmentOutcome } from "./AssessmentOutcome";
import { AssessmentFacts, AssessmentRecord, ReviewDate } from "./AssessmentRecord";
import { canManage, type Kind, type Version, useAssessments, viewOf } from "./queries";

function summary(row: Version) {
  const first = row.fields.description.trim().split(/\r?\n/, 1)[0] ?? "";
  return first.length > 110 ? first.slice(0, 107).trimEnd() + "…" : first;
}

function Failure({ error, retry }: { error: unknown; retry: () => void }) {
  const { t } = useTranslation("privacy");
  return error instanceof ApiError && error.status === 403 ? (
    <PageFailure kind="denied" title={t("assessment.denied")} />
  ) : (
    <PageFailure kind="load" title={t("assessment.load")} action={<RetryButton onClick={retry} />} />
  );
}

export function LinkedAssessments({
  access,
  kind,
  ...filters
}: {
  access: WorkspaceAccess;
  kind: Kind;
  vendor?: string;
  activity?: string;
  engagement?: string;
}) {
  if (isRoleRestricted(access, viewOf(kind))) return null;
  return <LinkedList access={access} kind={kind} filters={filters} />;
}

function LinkedList({
  access,
  kind,
  filters,
}: {
  access: WorkspaceAccess;
  kind: Kind;
  filters: Record<string, string>;
}) {
  const { t } = useTranslation("privacy");
  const [page, setPage] = useState(1);
  const query = useAssessments(access, kind, { ...filters, page: String(page) });
  const view = viewOf(kind);
  const rows = query.data?.records ?? [];
  if (!query.isError && !query.isLoading && !rows.length && page === 1) return null;
  return (
    <Region title={t(`navigation.${view}`)}>
      {query.isError ? (
        <Failure error={query.error} retry={() => void query.refetch()} />
      ) : query.isLoading ? (
        <RegionSkeleton label={t("assessment.loading")} rows={2} />
      ) : (
        <TightStack>
          {rows.map((r) => (
            <TextLink key={r.id} href={workspaceHref(view, { record: r.id })}>
              {summary(r)}
            </TextLink>
          ))}
          <Pager
            page={page}
            label={t("assessment.pages")}
            pageSize={25}
            itemCount={rows.length}
            hasMore={query.data?.hasMore}
            onChange={setPage}
          />
        </TightStack>
      )}
    </Region>
  );
}

export default function Assessments({ kind }: { kind: Kind }) {
  const { access, sessionKey, verifyingNavigation } = useWorkspaceRoute();
  const { t } = useTranslation("privacy");
  return access && !verifyingNavigation ? (
    <Register key={sessionKey} access={access} kind={kind} />
  ) : (
    <PageSkeleton kind="register" label={t("assessment.loading")} />
  );
}

function Register({ access, kind }: { access: WorkspaceAccess; kind: Kind }) {
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const { t } = useTranslation("privacy");
  const [editing, setEditing] = useState(false);
  const view = viewOf(kind);
  const title = t(`navigation.${view}`);
  const params = new URLSearchParams(search);
  const page = Math.max(1, Number.parseInt(params.get("page") ?? "1", 10) || 1);
  const record = params.get("record");
  const peek = params.get("peek");
  const history = params.get("history") === "true";
  const engagement = params.get("engagement");
  const filters: Record<string, string> = { page: String(page), history: String(history) };
  if (engagement) filters.engagement = engagement;
  const query = useAssessments(access, kind, record ? { id: record } : filters);
  const narrow = useIsNarrow();
  const rows = query.data?.records ?? [];
  const row = record ? rows[0] : undefined;
  const index = rows.findIndex((r) => r.id === peek);
  const focus = rows[index];
  const navigate = (next: Record<string, string>, options?: NavigateSearchOptions) =>
    onNavigateSearch(new URLSearchParams({ view, ...next }).toString(), options);
  const show = (pos: number) => {
    const target = rows[pos];
    if (target) navigate({ ...filters, peek: target.id }, { replace: true, settled: true });
  };
  const manager = canManage(access);
  const approves = row?.awaitingApproval && row.approver?.id === access.memberId ? row : undefined;
  const create =
    manager && (!record || (row && !row.superseded)) ? (
      <Button data-create-action="true"
        variant={approves ? "secondary" : "primary"}
        label={record ? t("assessment.edit") : t(`assessment.new_${kind}`)}
        onClick={() => setEditing(true)}
      />
    ) : undefined;
  const form =
    editing && manager && (!record || row) ? (
      <AssessmentForm
        key={record ?? kind}
        kind={kind}
        access={access}
        previous={row}
        close={() => setEditing(false)}
        saved={(id) => {
          setEditing(false);
          navigate({ record: id });
        }}
      />
    ) : undefined;
  const failure = query.isError ? <Failure error={query.error} retry={() => void query.refetch()} /> : undefined;
  if (record) {
    if (query.error instanceof ApiError && query.error.status === 404)
      return (
        <Page type="record" title={title}>
          <RecordNotFound
            title={t("assessment.missing")}
            description={t("actions.recordNotFoundHint")}
            back={{ label: title, href: workspaceHref(view) }}
          />
        </Page>
      );
    return (
      <Page
        type="record"
        title={row ? summary(row) : title}
        primaryAction={approves && !failure ? (
          <ApproveButton
            access={access}
            approval={{ kind, id: approves.id }}
            decision={t(`assessment.${approves.fields.outcome}`)}
            onApproved={(id) => navigate({ record: id })}
          />
        ) : create}
        secondaryActions={approves && !failure ? create : undefined}
        notice={failure}
        overlays={form}
        facts={row && !failure ? <AssessmentFacts row={row} /> : undefined}
        plainFacts
        leadFacts={[t("assessment.status"), t("assessment.owner")]}
        breadcrumbs={
          <Breadcrumbs label={t("processing.navigation")}>
            <BreadcrumbItem href={workspaceHref(view)}>{title}</BreadcrumbItem>
            <BreadcrumbItem isCurrent>{row ? summary(row) : title}</BreadcrumbItem>
          </Breadcrumbs>
        }
      >
        {query.isLoading ? (
          <PageSkeleton kind="record" label={t("assessment.loading")} hasOutcome />
        ) : row && !failure ? (
          <>
            <AssessmentOutcome kind={kind} row={row} />
            <AssessmentRecord access={access} kind={kind} row={row} />
          </>
        ) : null}
      </Page>
    );
  }
  const link = (r: Version) => (
    <Link
      href={workspaceHref(view, narrow ? { record: r.id } : { ...filters, peek: r.id })}
      aria-current={peek === r.id ? "true" : undefined}
      onClick={narrow ? undefined : (event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        navigate({ ...filters, peek: r.id }, { replace: peek !== null, settled: true });
      }}
    >
      {summary(r)}
    </Link>
  );
  const status = (r: Version) => <LifecycleText kind="assessment" state={r.fields.status} />;
  const person = (r: Version) => <Person person={r.owner} inline />;
  const review = (r: Version) => <ReviewDate fields={r.fields} />;
  const columns: TableColumn<Version>[] = [
    {
      key: "assessment",
      header: title,
      width: proportional(1, { minWidth: 0 }),
      renderCell: (r) => (
        <RowSummary
          title={link(r)}
          status={status(r)}
          statusSize="long"
          columns={[
            { key: "owner", size: "person", content: person(r) },
            { key: "review", size: "time", content: <ReviewDate fields={r.fields} isLabelled /> },
          ]}
          meta={person(r)}
          date={review(r)}
        />
      ),
    },
  ];
  const drawer =
    focus && !failure ? (
      <PeekPanel
        isOpen
        title={summary(focus)}
        status={status(focus)}
        onClose={() => navigate(filters, { unwindPeek: true, settled: true })}
        focusKey={focus.id}
        hasNavigation={rows.length > 1}
        onPrevious={index > 0 ? () => show(index - 1) : undefined}
        onNext={index + 1 < rows.length ? () => show(index + 1) : undefined}
        footer={
          <Button
            variant="secondary"
            label={t("assessment.open")}
            href={workspaceHref(view, { record: focus.id })}
          />
        }
      >
        <PeekBlock>
          <AssessmentFacts row={focus} peek />
        </PeekBlock>
        {focus.fields.residualRisk && (
          <PeekBlock title={t("assessment.residualRisk")}>{focus.fields.residualRisk}</PeekBlock>
        )}
      </PeekPanel>
    ) : null;
  // Every earlier version belongs to a current one, so an empty register has none to include.
  const nothingRecorded = Boolean(query.data) && !history && !engagement && page === 1 && rows.length === 0;
  return (
    <PageHostProvider areaTabs={<PrivacyListTabs view={view} />}>
      <Page
        type="register"
        title={title}
        primaryAction={create}
        overlays={form ?? drawer}
        notice={failure}
        secondaryActions={
          manager && !nothingRecorded ? (
            <Button
              variant="secondary"
              label={t(history ? "assessment.current" : "assessment.history")}
              href={workspaceHref(view, { history: String(!history) })}
            />
          ) : undefined
        }
      >
        {query.isLoading ? (
          <PageSkeleton kind="register" label={t("assessment.loading")} />
        ) : (
          !failure &&
          (rows.length || page > 1 ? (
            <RegisterTable
              kind="records"
              aria-label={title}
              columns={columns}
              data={rows}
              idKey="id"
              isOneColumnList
              factHeaders={[
                { key: "owner", label: t("assessment.owner") },
                { key: "review", label: t("assessment.reviewDate") },
                { key: "status", label: t("assessment.status") },
              ]}
              pagination={
                <Pager
                  label={t("assessment.pages")}
                  page={page}
                  pageSize={25}
                  itemCount={rows.length}
                  hasMore={query.data?.hasMore}
                  getPageHref={(p) => workspaceHref(view, { ...filters, page: String(p) })}
                />
              }
            />
          ) : (
            <EmptyState variant="first-use" headingLevel={2} hint={manager ? t(`assessment.emptyHint_${kind}`) : undefined}>
              {manager ? t(`assessment.empty_${kind}`) : t("assessment.emptyShared")}
            </EmptyState>
          ))
        )}
      </Page>
    </PageHostProvider>
  );
}
