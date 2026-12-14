import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useRunHref } from "../audit-engagements/reviewerRunLinks";
import { controlHref } from "../controls/links";
import { workspaceHref } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CheckTimestamp } from "../WorkspaceOverview";
import { isRouteRestricted } from "../workspace-session/selectors";
import { ReportStateText, ResultCounts } from "./CustomRules";
import DefineCustomRuleDrawer from "./DefineCustomRuleDrawer";
import { useCustomRule } from "./queries";
import { cadenceLabel, COVERAGE_LABELS, type CustomRuleResult } from "./transport";
import { useCustomRuleActions } from "./useCustomRuleActions";
import { ActionLink } from "../ui/layout/ActionLink";

function ResultCell({ result }: { result: CustomRuleResult }) {
  return (
    <InlineRow>
      <CheckResultBadge result={result.result} />
      {result.coverage !== "complete" && (
        <Text type="supporting" color="secondary">
          Coverage {COVERAGE_LABELS[result.coverage].toLowerCase()}{result.coverageReason ? `: ${result.coverageReason}` : ""}
        </Text>
      )}
    </InlineRow>
  );
}

/**
 * When the result was observed and the token that pushed it, on one line. An operator follows the time to the check
 * on Evidence; a reviewer follows it to the pinned item inside their engagement, or sees plain text when unpinned.
 */
function SourceLine({ result, href }: { result: CustomRuleResult; href?: string }) {
  const time = <DateText value={result.checkedAt} withTime />;
  return (
    <InlineFacts>
      <InlineFact>{href ? <Link href={href} hasUnderline>{time}</Link> : time}</InlineFact>
      <InlineFact>Self-reported</InlineFact>
      <InlineFact><bdi>{result.tokenName}</bdi></InlineFact>
    </InlineFacts>
  );
}

/** DESIGN.md pattern 1 (record detail): a custom rule, whether it is reported, and its self-reported results. */
export default function CustomRuleRecord({ access, ruleId, onAccessChange }: {
  access: WorkspaceAccess;
  ruleId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  useOwnPageHeader(true);
  const host = usePageHostContext();
  const detail = useCustomRule(access, ruleId);
  const heading = useRef<HTMLHeadingElement>(null);
  const loaded = detail.data;
  const runHref = useRunHref(access, onAccessChange, Boolean(loaded && loaded.results.length > 0));
  useRecordTitle(loaded?.entry.rule.title);
  const actions = useCustomRuleActions({
    access,
    rule: loaded?.entry.rule,
    onAccessChange,
    onWithdrawn: detail.withdraw,
  });

  useLayoutEffect(() => {
    if (loaded) heading.current?.focus();
  }, [loaded?.entry.rule.id]);

  const crumbs = (title: string) => (
    <Breadcrumbs label="Test navigation">
      <BreadcrumbItem href={testHref()}>Tests</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  // Out of scope (the rule is gone or hidden, or the reply was unreadable or mismatched): nothing read before stays shown.
  if (detail.unavailable) {
    if (detail.notFound) {
      return (
        <Page type="record" title="Custom rule" breadcrumbs={crumbs("Custom rule")}>
          <EmptyState title="Custom rule unavailable" description="This rule is not in the catalog for your workspace." headingLevel={2}
            actions={<ActionLink href={testHref()} label="Back to tests" />} />
        </Page>
      );
    }
    return (
      <Page type="record" title="Custom rule" breadcrumbs={crumbs("Custom rule")}>
        <PageFailure
          kind="denied"
          title="Custom rule unavailable"
          description="Could not confirm access to this custom rule in this workspace."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }
  if (!loaded) {
    if (detail.failure) {
      return (
        <Page type="record" title="Custom rule" breadcrumbs={crumbs("Custom rule")}>
          <PageFailure kind="load" title="Could not load this rule." onRetry={detail.retry} />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs("Custom rule")}
          />
          <PageSkeleton kind="record" label="Loading custom rule" />
        </ContentStack>
      </Page>
    );
  }

  const { entry, results } = loaded;
  const { rule } = entry;
  const { page } = detail;
  // A token that reports for this rule is created where tokens are, by a member who may create them.
  const tokenHref = !rule.retirement && !isRouteRestricted(access, "api-tokens", false)
    ? workspaceHref("api-tokens", { create: "push_results", rule: rule.id })
    : undefined;
  const overlays = (
    <>
      <OverlayPresence value={actions.editing}>
        {(editing) => (
          <DefineCustomRuleDrawer
            rule={editing}
            busy={actions.busy}
            error={actions.error}
            onClose={actions.close}
            onSubmit={({ title, description, passesWhen, failsWhen, cadenceHours }) =>
              void actions.edit(editing, { title, description, passesWhen, failsWhen, cadenceHours })}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={actions.retiring}>
        {(retiring) => (
          <ConfirmDialog
            onClose={actions.close}
            title={`Retire ${retiring.title}?`}
            description="Scripts can no longer report results for it, and it is no longer expected. Its past results stay."
            error={actions.error?.message}
            actionLabel="Retire rule"
            isBusy={actions.busy}
            returnFocusFallbackRef={heading}
            onConfirm={() => void actions.retire(retiring)}
          />
        )}
      </OverlayPresence>
    </>
  );
  const narrowColumns: TableColumn<CustomRuleResult>[] = [{
    key: "subject",
    header: "Result",
    renderCell: (result) => (
      <ItemLines lead={<MachineText>{result.subject}</MachineText>}>
        <ResultCell result={result} />
        <SourceLine result={result} href={runHref(result.checkId)} />
      </ItemLines>
    ),
  }];
  const columns: TableColumn<CustomRuleResult>[] = [
    { key: "subject", header: "Subject", renderCell: (result) => <MachineText>{result.subject}</MachineText> },
    { key: "result", header: "Result", renderCell: (result) => <ResultCell result={result} /> },
    { key: "observed", header: "Observed", renderCell: (result) => <SourceLine result={result} href={runHref(result.checkId)} /> },
  ];

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(rule.title)}
      title={rule.title}
      description={rule.description}
      headingRef={heading}
      primaryAction={actions.canManage
        ? <Button label="Edit rule" variant="primary" onClick={actions.openEdit} />
        : undefined}
      secondaryActions={tokenHref || actions.canManage ? (
        <>
          {tokenHref && <Button label="Create API token" variant="secondary" href={tokenHref} />}
          {actions.canManage && (
            <PageHeaderMenu
              label={`More actions for ${rule.title}`}
              items={[{ label: "Retire rule", variant: "destructive", onClick: actions.openRetire }]}
            />
          )}
        </>
      ) : undefined}
      overlays={overlays}
      notice={detail.failure ? (
        <PageFailure
          kind="refresh"
          title="Could not refresh this rule."
          description={<>Showing results loaded <CheckTimestamp value={new Date(detail.loadedAt ?? Date.now()).toISOString()} />.</>}
          onRetry={detail.retry}
        />
      ) : undefined}
      facts={(
        <Facts placement="page">
          <MetadataListItem label="State"><ReportStateText entry={entry} /></MetadataListItem>
          <MetadataListItem label="Latest results"><ResultCounts results={entry.results} /></MetadataListItem>
          <MetadataListItem label="Last reported">
            {entry.latestReportedAt ? <DateText value={entry.latestReportedAt} withTime /> : "Never"}
          </MetadataListItem>
          {!rule.retirement && <MetadataListItem label="Expected">{cadenceLabel(rule.cadenceHours)}</MetadataListItem>}
          <MetadataListItem label="Source">Self-reported through an API token</MetadataListItem>
        </Facts>
      )}
    >
      <Region title="Results" level={2} meta={results.length > 0 ? "Newest first" : undefined}>
        {results.length === 0 && page === 1 ? (
          rule.retirement
            ? <EmptyState isCompact headingLevel={3} title="No results" description="The rule was retired before a script reported one." />
            : <EmptyState isCompact headingLevel={3} title="No result yet"
              description="A script reports one with an API token that holds the push scope for this rule." />
        ) : (
          <RegisterTable
            kind="log"
            data={results}
            idKey="checkId"
            columns={columns}
            narrowColumns={narrowColumns}
            pagination={(page > 1 || detail.hasMore) ? (
              <Pagination variant="none" page={page} hasMore={detail.hasMore} onChange={detail.goTo}
                isDisabled={!detail.settled} label="Result pages" />
            ) : undefined}
          />
        )}
      </Region>
      <Region title="Definition" level={2}>
        <Facts placement="stack">
          <MetadataListItem label="Identifier"><Identifier value={rule.id} label="rule identifier" isWhole /></MetadataListItem>
          <MetadataListItem label="Passes when">{rule.passesWhen}</MetadataListItem>
          <MetadataListItem label="Fails when">{rule.failsWhen}</MetadataListItem>
          <MetadataListItem label="Without complete coverage">
            A result that is incomplete or states no coverage is insufficient evidence; a failure stays a failure.
          </MetadataListItem>
          <MetadataListItem label="Defined">
            <Person person={rule.createdBy} secondary={<DateText value={rule.createdAt} />} inline />
          </MetadataListItem>
          {rule.version > 1 && <MetadataListItem label="Version">{rule.version}</MetadataListItem>}
          {rule.retirement && (
            <MetadataListItem label="Retired">
              <Person person={rule.retirement.retiredBy} secondary={<DateText value={rule.retirement.retiredAt} />} inline />
            </MetadataListItem>
          )}
        </Facts>
      </Region>
      {access.role === "operator" && (
        <Region title="Pinned to controls" level={2}>
          {loaded.controls.length === 0 ? (
            <EmptyState isCompact headingLevel={3} title="Not pinned yet"
              description="Pin one of this rule's results from a control's evidence." />
          ) : (
            <TightStack>
              {loaded.controls.map((control) => (
                <Link key={control.controlId} href={controlHref(control.controlId)} hasUnderline>{control.title}</Link>
              ))}
            </TightStack>
          )}
        </Region>
      )}
    </Page>
  );
}
