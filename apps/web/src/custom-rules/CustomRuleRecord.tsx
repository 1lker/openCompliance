import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import type { TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { useRunHref } from "../audit-engagements/reviewerRunLinks";
import { controlHref } from "../controls/links";
import { workspaceHref } from "../routes/paths";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ConnectionFact } from "../test-catalog/ConnectionFact";
import { testHref } from "../test-catalog/display";
import { hasTestOwnership, TestOwnerFact, TestOwnership } from "../test-catalog/TestOwnerFact";
import { TestTicketLine, useHasTicket, useOpenTicket } from "../test-tickets/TestTicket";
import { DateText } from "../ui/DateText";
import { DescriptionTip } from "../ui/DescriptionTip";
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
  RecordText,
  RecordTexts,
  Region,
  RegisterTable,
  TightStack,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ResultActions } from "../ui/overlay/ResultCard";
import { PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { CheckTimestamp } from "../WorkspaceOverview";
import { isRouteRestricted } from "../workspace-session/selectors";
import { conditionsText, joinConditions, matchKeyLabel, passesWhenText, sourceLabel } from "./conditions";
import { hidesOldPass, ReportStateText, ResultCounts } from "./CustomRules";
import { CustomRuleOutcome, ResourcesToReview } from "./CustomRuleOutcome";
import CustomTestDrawer from "./CustomTestDrawer";
import DefineCustomRuleDrawer from "./DefineCustomRuleDrawer";
import { EvaluationCaution, EvaluationTally } from "./EvaluationSummary";
import { useCustomRule } from "./queries";
import { cadenceLabel, isConnectedTest, type CustomRuleResult } from "./transport";
import { useCustomRuleActions } from "./useCustomRuleActions";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { Pager, RecordNotFound } from "../ui/states";
import { TextLink } from "../ui/layout/TextLink";

function ResultCell({ result }: { result: CustomRuleResult }) {
  const { t } = useTranslation("policies-risks-checks");
  const coverage = result.coverage === "incomplete" ? t("rules.coverageIncomplete") : t("rules.coverageNotStated");
  return (
    <InlineRow>
      <CheckResultBadge result={result.result} />
      {result.evaluation && <EvaluationTally evaluation={result.evaluation} />}
      {!result.evaluation && result.coverage !== "complete" && (
        <Text type="supporting" color="secondary">
          {result.coverageReason ? t("rules.coverageReason", { coverage, reason: result.coverageReason }) : coverage}
        </Text>
      )}
    </InlineRow>
  );
}

/** The version of the test that produced a result, with that version's conditions behind an (i). */
function VersionCell({ result }: { result: CustomRuleResult }) {
  const { t } = useTranslation("policies-risks-checks");
  const version = formatInlineCount(result.ruleVersion);
  return result.conditions && (
    <InlineRow>
      <Text type="supporting" color="secondary">{t("customTests.version", { version })}</Text>
      <DescriptionTip title={t("customTests.versionConditions", { version })} description={conditionsText(result.conditions)} />
    </InlineRow>
  );
}

/**
 * When the result was observed and the token that pushed it, on one line. An operator follows the time to the check
 * on Evidence; a reviewer follows it to the pinned item inside their engagement, or sees plain text when unpinned.
 */
function SourceLine({ result, href }: { result: CustomRuleResult; href?: string }) {
  const { t } = useTranslation("policies-risks-checks");
  const time = <DateText value={result.checkedAt} withTime />;
  return (
    <InlineFacts>
      <InlineFact>{href ? <TextLink href={href}>{time}</TextLink> : time}</InlineFact>
      {!result.conditions && <InlineFact>{t("rules.selfReported")}</InlineFact>}
      {!result.conditions && <InlineFact><bdi>{result.tokenName}</bdi></InlineFact>}
    </InlineFacts>
  );
}

/** DESIGN.md pattern 1 (record detail): a custom rule, whether it is reported, and its results, self-reported
 * or judged on connected data. */
export default function CustomRuleRecord({ access, ruleId, onAccessChange }: {
  access: WorkspaceAccess;
  ruleId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  useOwnPageHeader(true);
  const host = usePageHostContext();
  const detail = useCustomRule(access, ruleId);
  const heading = useRef<HTMLHeadingElement>(null);
  const loaded = detail.data;
  const runHref = useRunHref(access, onAccessChange, Boolean(loaded && loaded.results.length > 0));
  useRecordTitle(loaded?.entry.rule.title);
  const hasTicket = useHasTicket(access, ruleId);
  const failing = Boolean(loaded && !loaded.entry.rule.retirement && loaded.entry.results.failed > 0);
  const ticket = useOpenTicket({ access, ruleId, failing, custom: true });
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
    <Breadcrumbs label={t("rules.navigation")}>
      <BreadcrumbItem href={testHref()}>{t("rules.tests")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  // Out of scope (the rule is gone or hidden, or the reply was unreadable or mismatched): nothing read before stays shown.
  if (detail.unavailable) {
    if (detail.notFound) {
      return (
        <Page type="record" title={t("rules.record")} breadcrumbs={crumbs(t("rules.record"))}>
          <RecordNotFound title={t("rules.notFound")} description={t("rules.notFoundHint")} back={{ href: testHref(), label: t("rules.back") }} />
        </Page>
      );
    }
    return (
      <Page type="record" title={t("rules.record")} breadcrumbs={crumbs(t("rules.record"))}>
        <PageUnavailable back={{ href: testHref(), label: t("rules.back") }} />
      </Page>
    );
  }
  if (!loaded) {
    if (detail.failure) {
      return (
        <Page type="record" title={t("rules.record")} breadcrumbs={crumbs(t("rules.record"))}>
          <PageFailure kind="load" title={t("rules.loadRuleFailed")} onRetry={detail.retry} />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs(t("rules.record"))}
          />
          <PageSkeleton kind="record" label={t("rules.loadingRule")} />
        </ContentStack>
      </Page>
    );
  }

  const { entry, results } = loaded;
  const { rule } = entry;
  const test = isConnectedTest(rule) ? rule : undefined;
  // The newest result names the resources to review; page 1 always starts with it.
  const latest = detail.page === 1 ? results[0]?.evaluation ?? undefined : undefined;
  const { page } = detail;
  // A token that reports for this rule is created where tokens are, by a member who may create them.
  const tokenHref = !test && !rule.retirement && !isRouteRestricted(access, "api-tokens", false)
    ? workspaceHref("api-tokens", { create: "push_results", rule: rule.id })
    : undefined;
  const retireLabel = test ? t("customTests.retire") : t("rules.retire");
  const overlays = (
    <>
      {ticket.drawer}
      <OverlayPresence value={actions.editing}>
        {(editing) => (isConnectedTest(editing) ? (
          <CustomTestDrawer
            access={access}
            rule={editing}
            controls={loaded.checkedControls.map(({ controlId, title }) => ({ id: controlId, title }))}
            busy={actions.busy}
            error={actions.error?.message}
            onClose={actions.close}
            onSubmit={(input) => void actions.editTest(editing, input)}
            onAccessChange={onAccessChange}
          />
        ) : (
          <DefineCustomRuleDrawer
            rule={editing}
            busy={actions.busy}
            error={actions.error}
            onClose={actions.close}
            onSubmit={({ title, description, passesWhen, failsWhen, cadenceHours }) =>
              void actions.edit(editing, { title, description, passesWhen, failsWhen, cadenceHours })}
          />
        ))}
      </OverlayPresence>
      <OverlayPresence value={actions.retiring}>
        {(retiring) => (
          <ConfirmDialog
            onClose={actions.close}
            title={t("rules.retireTitle", { title: retiring.title })}
            description={test ? t("customTests.retireHint") : t("rules.retireHint")}
            error={actions.error?.message}
            actionLabel={retireLabel}
            isBusy={actions.busy}
            returnFocusFallbackRef={heading}
            onConfirm={() => void actions.retire(retiring)}
          />
        )}
      </OverlayPresence>
    </>
  );
  // It stands with what failed, where the command menu also finds it.
  const ticketAction = ticket.button && <ResultActions>{ticket.button}</ResultActions>;
  const narrowColumns: TableColumn<CustomRuleResult>[] = [{
    key: "subject",
    header: t("rules.result"),
    renderCell: (result) => (
      <ItemLines lead={result.evaluation ? undefined : <MachineText>{result.subject}</MachineText>}>
        <ResultCell result={result} />
        <SourceLine result={result} href={runHref(result.checkId)} />
        <VersionCell result={result} />
      </ItemLines>
    ),
  }];
  const resultColumns: TableColumn<CustomRuleResult>[] = [
    { key: "result", header: t("rules.result"), renderCell: (result) => <ResultCell result={result} /> },
    { key: "observed", header: t("rules.observed"), renderCell: (result) => <SourceLine result={result} href={runHref(result.checkId)} /> },
  ];
  const columns: TableColumn<CustomRuleResult>[] = [
    { key: "subject", header: t("rules.subject"), renderCell: (result) => <MachineText>{result.subject}</MachineText> },
    ...resultColumns,
  ];
  const testColumns: TableColumn<CustomRuleResult>[] = [
    ...resultColumns,
    { key: "version", header: t("rules.version"), renderCell: (result) => <VersionCell result={result} /> },
  ];

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(rule.title)}
      title={rule.title}
      summary={test && rule.description === rule.passesWhen ? undefined : rule.description}
      headingRef={heading}
      primaryAction={actions.canManage
        ? <Button label={test ? t("customTests.editTest") : t("rules.edit")} variant="primary" onClick={actions.openEdit} />
        : undefined}
      secondaryActions={tokenHref || actions.canManage ? (
        <>
          {tokenHref && <Button label={t("rules.createToken")} variant="secondary" href={tokenHref} />}
          {actions.canManage && (
            <PageHeaderMenu
              label={t("rules.moreActions", { title: rule.title })}
              items={[{ label: retireLabel, variant: "destructive", onClick: actions.openRetire }]}
            />
          )}
        </>
      ) : undefined}
      overlays={overlays}
      notice={detail.failure ? (
        <PageFailure
          kind="refresh"
          title={t("rules.refreshRuleFailed")}
          description={<Trans ns="policies-risks-checks" i18nKey="rules.showingLoaded"
            components={{ time: <CheckTimestamp value={new Date(detail.loadedAt ?? Date.now()).toISOString()} /> }} />}
          onRetry={detail.retry}
        />
      ) : undefined}
      plainFacts
      leadFacts={[t("rules.latest"), t("customTests.connection"), test ? t("customTests.owner") : t("rules.state")]}
      facts={(
        <Facts placement="page">
          {loaded.sourceDisconnectedAt && !rule.retirement && (
            <MetadataListItem label={t("customTests.connection")}>
              <ConnectionFact state="not_configured" since={loaded.sourceDisconnectedAt}
                action={isRouteRestricted(access, "connectors", false) ? undefined
                  : <TextLink href={workspaceHref("connectors")}>{t("customTests.openConnectors")}</TextLink>} />
            </MetadataListItem>
          )}
          {(!test || (entry.state !== "reported" && entry.state !== "source_disconnected")) && (
            <MetadataListItem label={t("rules.state")}><ReportStateText entry={entry} /></MetadataListItem>
          )}
          <MetadataListItem label={t("rules.latest")}>
            {hidesOldPass(entry) ? <ReportStateText entry={entry} />
              : latest && results[0] ? <ResultCell result={results[0]} /> : <ResultCounts results={entry.results} />}
          </MetadataListItem>
          {hasTicket && (
            <MetadataListItem label={t("customTests.ticket")}>
              <TestTicketLine access={access} ruleId={rule.id} failing={failing} />
            </MetadataListItem>
          )}
          {test ? (
            <>
              {latest && (
                <MetadataListItem label={t("customTests.collected")}><DateText value={latest.collectedAt} withTime /></MetadataListItem>
              )}
              {!rule.retirement && <MetadataListItem label={t("customTests.runs")}>{t("customTests.runsAfter")}</MetadataListItem>}
              <MetadataListItem label={t("rules.source")}>{sourceLabel(test.conditions.source)}</MetadataListItem>
              {test.conditions.comparedWith && (
                <MetadataListItem label={t("customTests.compare.with")}>
                  {sourceLabel(test.conditions.comparedWith.source)}
                  <InlineFacts>
                    {latest?.compared?.collectedAt && (
                      <InlineFact><DateText value={latest.compared.collectedAt} withTime /></InlineFact>
                    )}
                    {latest?.compared && latest.compared.unmatchable > 0 && (
                      <InlineFact>
                        {t("customTests.compare.unmatchable", {
                          count: latest.compared.unmatchable,
                          value: formatInlineCount(latest.compared.unmatchable),
                          key: matchKeyLabel(test.conditions.comparedWith.matchBy),
                        })}
                      </InlineFact>
                    )}
                  </InlineFacts>
                </MetadataListItem>
              )}
              {access.role === "operator" && !rule.retirement && (
                <MetadataListItem label={t("customTests.owner")}>
                  <TestOwnerFact access={access} ruleId={rule.id} owner={loaded.owner} onChanged={detail.retry}
                    onReload={detail.retry} onAccessChange={onAccessChange} />
                </MetadataListItem>
              )}
              {access.role === "operator" && !rule.retirement && hasTestOwnership(access, loaded.owner) && (
                <MetadataListItem label={t("security-operations:remediation.ownership")}>
                  <TestOwnership access={access} ruleId={rule.id} owner={loaded.owner} onChanged={detail.retry} onAccessChange={onAccessChange} />
                </MetadataListItem>
              )}
            </>
          ) : (
            <>
              <MetadataListItem label={t("rules.lastReported")}>
                {entry.latestReportedAt ? <DateText value={entry.latestReportedAt} withTime /> : t("rules.never")}
              </MetadataListItem>
              {!rule.retirement && <MetadataListItem label={t("rules.expected")}>{cadenceLabel(rule.cadenceHours)}</MetadataListItem>}
              <MetadataListItem label={t("rules.source")}>{t("rules.throughToken")}</MetadataListItem>
            </>
          )}
        </Facts>
      )}
    >
      <CustomRuleOutcome entry={entry} latest={detail.page === 1 ? results[0] : undefined} isReviewer={access.role === "reviewer"} />
      {latest && (
        <Region title={t("customTests.resources")} level={2}>
          <EvaluationCaution evaluation={latest} />
          {latest.resources.length > 0
            ? <ResourcesToReview evaluation={latest} conditions={results[0]?.conditions ?? null} />
            : <EmptyState isCompact headingLevel={3} title={t("customTests.noResources")} />}
          {ticketAction}
        </Region>
      )}
      <Region title={t("rules.results")} level={2} meta={results.length > 0 ? t("rules.newest") : undefined}>
        {results.length === 0 && page === 1 ? (
          rule.retirement
            ? <EmptyState isCompact headingLevel={3} title={t("rules.noResults")} />
            : <EmptyState isCompact headingLevel={3} title={t("rules.noResult")}
              description={test ? t("customTests.noResultHint") : t("rules.noResultHint")} />
        ) : (
          <RegisterTable
            kind="log"
            data={results}
            idKey="checkId"
            columns={test ? testColumns : columns}
            narrowColumns={narrowColumns}
            pagination={(page > 1 || detail.hasMore) ? (
              <Pager page={page} pageSize={REGISTER_PAGE_SIZE} itemCount={results.length} hasMore={detail.hasMore}
                onChange={detail.goTo} isDisabled={!detail.settled} label={t("rules.resultPages")} />
            ) : undefined}
          />
        )}
        {!latest && ticketAction}
      </Region>
      <Region title={t("rules.definition")} level={2}>
        <RecordTexts>
          <RecordText label={t("rules.identifier")}><Identifier value={rule.id} label={t("rules.ruleIdentifier")} isWhole /></RecordText>
          {test ? (
            <>
              <RecordText label={t("customTests.appliesTo")}>
                {test.conditions.appliesTo.length > 0
                  ? joinConditions(test.conditions.appliesTo, "all") : t("customTests.everyResource")}
              </RecordText>
              <RecordText label={t("rules.passesWhen")}>
                {passesWhenText(test.conditions)}
              </RecordText>
            </>
          ) : (
            <>
              <RecordText label={t("rules.passesWhen")}>{rule.passesWhen}</RecordText>
              <RecordText label={t("rules.failsWhen")}>{rule.failsWhen}</RecordText>
              <RecordText label={t("rules.partialCoverage")}>
                {t("rules.partialHint")}
              </RecordText>
            </>
          )}
          <RecordText label={t("rules.defined")}>
            <Person person={rule.createdBy} secondary={<DateText value={rule.createdAt} />} inline />
          </RecordText>
          {rule.version > 1 && <RecordText label={t("rules.version")}>{formatInlineCount(rule.version)}</RecordText>}
          {rule.retirement && (
            <RecordText label={t("rules.retired")}>
              <Person person={rule.retirement.retiredBy} secondary={<DateText value={rule.retirement.retiredAt} />} inline />
            </RecordText>
          )}
        </RecordTexts>
      </Region>
      {access.role === "operator" && test && (
        <Region title={t("customTests.controls")} level={2}>
          {loaded.checkedControls.length === 0 ? (
            <EmptyState isCompact headingLevel={3} title={t("customTests.noControls")} />
          ) : (
            <TightStack>
              {loaded.checkedControls.map((control) => (
                <TextLink key={control.controlId} href={controlHref(control.controlId)}>{control.title}</TextLink>
              ))}
            </TightStack>
          )}
        </Region>
      )}
      {access.role === "operator" && (
        <Region title={t("rules.pinned")} level={2}>
          {loaded.controls.length === 0 ? (
            <EmptyState isCompact headingLevel={3} title={t("rules.notPinned")}
              description={t("rules.pinHint")} />
          ) : (
            <TightStack>
              {loaded.controls.map((control) => (
                <TextLink key={control.controlId} href={controlHref(control.controlId)}>{control.title}</TextLink>
              ))}
            </TightStack>
          )}
        </Region>
      )}
    </Page>
  );
}
