import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { testTitle } from "../i18n/testTitles";
import { formatCount } from "../ui/format";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { controlReviewKeys } from "../control-reviews/queries";
import { listControlReviews } from "../control-reviews/transport";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { withRequestTimeout } from "../shared/timeouts";
import { versionLabel } from "../test-catalog/display";
import { readCatalog, testForRule, type TestCatalogEntry } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import {
  Actions,
  ContentStack,
  EmptyState,
  Facts,
  InlineFacts,
  MachineText,
  PageFailure,
  Region,
  Rows,
  TightStack,
  Timeline,
  TimelineEntry,
} from "../ui/layout";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { ListItem } from "@astryxdesign/core/List";
import { evidenceTypeLabel, INTERVAL_LABELS } from "./evidenceType";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control, ControlFieldChange, ControlRetirement, ControlRevision } from "./transport";
import { useControlHistory } from "./useControlHistory";

const PROSE_FIELD_KEYS: ReadonlySet<string> = new Set([
  "title",
  "objective",
  "scope",
  "applicabilityRationale",
  "applicability_rationale",
]);

interface FieldRow {
  key: string;
  label: string;
  read: (control: Control) => string | null;
  show: (control: Control, entries?: readonly TestCatalogEntry[]) => ReactNode;
  compareOnlyWhenBothPresent?: boolean;
}

function Absent({ label }: { label?: string }) {
  const { t } = useTranslation("controls-frameworks");
  return <Text color="secondary">{label ?? t("cleared")}</Text>;
}

const ABSENT_BEFORE_LABEL: Record<string, string> = {
  get applicabilityRationale() { return translate("noRationale"); },
  get applicability_rationale() { return translate("noRationale"); },
  get evidenceCadence() { return translate("noEvidenceType"); },
  get evidence_cadence() { return translate("noEvidenceType"); },
  get evidenceInterval() { return translate("noInterval"); },
  get evidence_interval() { return translate("noInterval"); },
  get evidenceGraceDays() { return translate("noGraceWindow"); },
  get evidence_grace_days() { return translate("noGraceWindow"); },
  get evidenceAssignee() { return translate("noAssignee"); },
  get evidence_assignee() { return translate("noAssignee"); },
  get automatedRule() { return translate("noTest"); },
  get automated_rule() { return translate("noTest"); },
  get reviewIntervalMonths() { return translate("noInterval"); },
  get review_interval_months() { return translate("noInterval"); },
};

function absentBeforeLabel(field: string): string {
  return ABSENT_BEFORE_LABEL[field] ?? translate("cleared");
}

function absentAfterLabel(field: string): string {
  if (field === "evidenceInterval" || field === "evidence_interval"
    || field === "reviewIntervalMonths" || field === "review_interval_months") {
    return translate("noInterval");
  }
  return translate("cleared");
}

function entryTitle(entries: readonly TestCatalogEntry[] | undefined, rule: string): string | undefined {
  const title = entries && testForRule(entries, rule)?.title;
  return title && testTitle(title);
}

function AutomatedRuleValue({
  rule,
  entries,
  includeVersion = false,
}: {
  rule: string;
  entries: readonly TestCatalogEntry[] | undefined;
  includeVersion?: boolean;
}) {
  const title = entryTitle(entries, rule);
  if (!title) return <MachineText>{rule}</MachineText>;
  if (!includeVersion) return <Text>{title}</Text>;
  return <InlineFacts tone="body" items={[title, versionLabel(rule)]} />;
}

function hasAutomatedRuleReference(revisions: readonly ControlRevision[]): boolean {
  return revisions.some((revision) => Boolean(revision.automatedRule)
    || revision.changes?.some((change) => change.field === "automated_rule") === true);
}

function RuleCatalogLoader({
  access,
  onAccessError,
  onEntries,
}: {
  access: WorkspaceAccess;
  onAccessError: (failure: unknown) => boolean;
  onEntries: (entries: readonly TestCatalogEntry[] | undefined) => void;
}) {
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const onAccessChange = useCallback((error?: ApiError) => { if (error) onAccessError(error); }, [onAccessError]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const entries = catalog.data?.value.entries;
  useEffect(() => {
    onEntries(entries);
  }, [entries, onEntries]);
  return null;
}

function formatGraceDays(days: number): string {
  return translate("intervalDays", { count: days, value: formatCount(days) });
}

function formatReviewInterval(months: number): string {
  return translate("monthlyInterval", { count: months, value: formatCount(months) });
}

const CONTROL_HISTORY_FIELDS: readonly FieldRow[] = [
  {
    key: "title",
    get label() { return translate("title"); },
    read: (control) => control.title,
    show: (control) => <Text>{control.title}</Text>,
  },
  {
    key: "objective",
    get label() { return translate("objective"); },
    read: (control) => control.objective,
    show: (control) => <WrittenText>{control.objective}</WrittenText>,
  },
  {
    key: "scope",
    get label() { return translate("scope"); },
    read: (control) => control.scope,
    show: (control) => <WrittenText>{control.scope}</WrittenText>,
  },
  {
    key: "owner",
    get label() { return translate("owner"); },
    read: (control) => control.ownerMemberId,
    show: (control) => <MemberPerson person={control.owner} operator={control.ownerActive} inline />,
  },
  {
    key: "applicability",
    get label() { return translate("applicability"); },
    read: (control) => control.applicability,
    show: (control) => <Text>{control.applicability === "applicable" ? translate("applicable") : translate("excluded")}</Text>,
  },
  {
    key: "applicabilityRationale",
    get label() { return translate("applicabilityRationale"); },
    read: (control) => control.applicabilityRationale ?? null,
    show: (control) => (control.applicabilityRationale ? <WrittenText>{control.applicabilityRationale}</WrittenText> : <Absent />),
  },
  {
    key: "nextReviewOn",
    get label() { return translate("nextReview"); },
    read: (control) => control.nextReviewOn,
    show: (control) => <DateText value={control.nextReviewOn} />,
  },
  {
    key: "evidenceCadence",
    get label() { return translate("evidenceType"); },
    read: (control) => control.evidenceCadence ?? null,
    show: (control) => <Text>{evidenceTypeLabel(control.evidenceCadence)}</Text>,
  },
  {
    key: "evidenceInterval",
    get label() { return translate("collectionInterval"); },
    read: (control) => control.evidenceInterval ?? null,
    show: (control) => (control.evidenceInterval ? <Text>{INTERVAL_LABELS[control.evidenceInterval]}</Text> : <Absent />),
  },
  {
    key: "evidenceGraceDays",
    get label() { return translate("graceWindow"); },
    read: (control) => (control.evidenceGraceDays != null ? String(control.evidenceGraceDays) : null),
    show: (control) => (control.evidenceGraceDays != null ? <Text>{formatGraceDays(control.evidenceGraceDays)}</Text> : <Absent />),
  },
  {
    key: "evidenceAssignee",
    get label() { return translate("evidenceAssignee"); },
    read: (control) => control.evidenceAssigneeMemberId ?? null,
    show: (control) => (control.evidenceAssigneeMemberId
      ? <MemberPerson person={control.evidenceAssignee} inline />
      : <Absent />),
  },
  {
    key: "automatedRule",
    get label() { return translate("automatedTest"); },
    read: (control) => control.automatedRule ?? null,
    show: (control, entries) => (control.automatedRule
      ? <AutomatedRuleValue rule={control.automatedRule} entries={entries} />
      : <Absent />),
  },
  {
    key: "reviewIntervalMonths",
    get label() { return translate("reviewInterval"); },
    read: (control) => (control.reviewIntervalMonths != null ? String(control.reviewIntervalMonths) : null),
    show: (control) => (control.reviewIntervalMonths != null
      ? <Text>{formatReviewInterval(control.reviewIntervalMonths)}</Text>
      : <Absent />),
    compareOnlyWhenBothPresent: true,
  },
];

interface RenderedChange {
  key: string;
  label: string;
  before: ReactNode;
  after: ReactNode;
}

function renderServerChange(
  change: ControlFieldChange,
  entries: readonly TestCatalogEntry[] | undefined,
): RenderedChange {
  switch (change.field) {
    case "title":
      return { key: change.field, label: translate("title"), before: <Text>{change.before}</Text>, after: <Text>{change.after}</Text> };
    case "objective":
      return { key: change.field, label: translate("objective"), before: <WrittenText>{change.before}</WrittenText>, after: <WrittenText>{change.after}</WrittenText> };
    case "scope":
      return { key: change.field, label: translate("scope"), before: <WrittenText>{change.before}</WrittenText>, after: <WrittenText>{change.after}</WrittenText> };
    case "owner":
      return { key: change.field, label: translate("owner"), before: <Person person={change.before} inline />, after: <Person person={change.after} inline /> };
    case "applicability":
      return {
        key: change.field,
        label: translate("applicability"),
        before: <Text>{change.before === "applicable" ? translate("applicable") : translate("excluded")}</Text>,
        after: <Text>{change.after === "applicable" ? translate("applicable") : translate("excluded")}</Text>,
      };
    case "applicability_rationale":
      return {
        key: change.field,
        label: translate("applicabilityRationale"),
        before: change.before ? <WrittenText>{change.before}</WrittenText> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after ? <WrittenText>{change.after}</WrittenText> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "next_review_on":
      return {
        key: change.field,
        label: translate("nextReview"),
        before: <DateText value={change.before} />,
        after: <DateText value={change.after} />,
      };
    case "evidence_cadence":
      return {
        key: change.field,
        label: translate("evidenceType"),
        before: change.before ? <Text>{evidenceTypeLabel(change.before)}</Text> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after ? <Text>{evidenceTypeLabel(change.after)}</Text> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "automated_rule": {
      const sameEntry = Boolean(
        change.before && change.after
        && entryTitle(entries, change.before)
        && entryTitle(entries, change.before) === entryTitle(entries, change.after),
      );
      return {
        key: change.field,
        label: translate("automatedTest"),
        before: change.before
          ? <AutomatedRuleValue rule={change.before} entries={entries} includeVersion={sameEntry} />
          : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after
          ? <AutomatedRuleValue rule={change.after} entries={entries} includeVersion={sameEntry} />
          : <Absent label={absentAfterLabel(change.field)} />,
      };
    }
    case "evidence_interval":
      return {
        key: change.field,
        label: translate("collectionInterval"),
        before: change.before ? <Text>{INTERVAL_LABELS[change.before]}</Text> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after ? <Text>{INTERVAL_LABELS[change.after]}</Text> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "evidence_grace_days":
      return {
        key: change.field,
        label: translate("graceWindow"),
        before: change.before != null ? <Text>{formatGraceDays(change.before)}</Text> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after != null ? <Text>{formatGraceDays(change.after)}</Text> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "evidence_assignee":
      return {
        key: change.field,
        label: translate("evidenceAssignee"),
        before: change.before ? <Person person={change.before} inline /> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after ? <Person person={change.after} inline /> : <Absent label={absentAfterLabel(change.field)} />,
      };
    case "review_interval_months":
      return {
        key: change.field,
        label: translate("reviewInterval"),
        before: change.before != null ? <Text>{formatReviewInterval(change.before)}</Text> : <Absent label={absentBeforeLabel(change.field)} />,
        after: change.after != null ? <Text>{formatReviewInterval(change.after)}</Text> : <Absent label={absentAfterLabel(change.field)} />,
      };
  }
}

function renderedChanges(
  revision: ControlRevision,
  previous: Control | undefined,
  entries: readonly TestCatalogEntry[] | undefined,
): RenderedChange[] {
  if (revision.changes !== undefined) {
    return revision.changes.map((change) => renderServerChange(change, entries));
  }
  if (!previous) return [];
  return CONTROL_HISTORY_FIELDS
    .filter((field) => {
      const before = field.read(previous);
      const after = field.read(revision);
      if (field.compareOnlyWhenBothPresent && (before === null || after === null)) return false;
      return before !== after;
    })
    .map((field) => {
      if (field.key === "automatedRule") {
        const beforeRule = previous.automatedRule ?? null;
        const afterRule = revision.automatedRule ?? null;
        const sameEntry = Boolean(
          beforeRule && afterRule
          && entryTitle(entries, beforeRule)
          && entryTitle(entries, beforeRule) === entryTitle(entries, afterRule),
        );
        return {
          key: field.key,
          label: field.label,
          before: beforeRule
            ? <AutomatedRuleValue rule={beforeRule} entries={entries} includeVersion={sameEntry} />
            : <Absent label={absentBeforeLabel(field.key)} />,
          after: afterRule
            ? <AutomatedRuleValue rule={afterRule} entries={entries} includeVersion={sameEntry} />
            : <Absent label={absentAfterLabel(field.key)} />,
        };
      }
      return {
        key: field.key,
        label: field.label,
        before: field.read(previous) === null
          ? <Absent label={absentBeforeLabel(field.key)} />
          : field.show(previous, entries),
        after: field.read(revision) === null
          ? <Absent label={absentAfterLabel(field.key)} />
          : field.show(revision, entries),
      };
    });
}

function FullRevisionFacts({
  control,
  entries,
}: {
  control: Control;
  entries: readonly TestCatalogEntry[] | undefined;
}) {
  const { t } = useTranslation("controls-frameworks");
  const populated = CONTROL_HISTORY_FIELDS.filter((field) => field.read(control) !== null);
  const metaFields = populated.filter((field) => !PROSE_FIELD_KEYS.has(field.key));
  const proseFields = populated.filter((field) => PROSE_FIELD_KEYS.has(field.key));
  return (
    <ContentStack role="group" aria-label={t("fullRevision")}>
      {metaFields.length > 0 && (
        <Facts aria-label={t("revisionMetadata")}>
          {metaFields.map((field) => (
            <MetadataListItem key={field.key} label={field.label}>
              {field.show(control, entries)}
            </MetadataListItem>
          ))}
        </Facts>
      )}
      {proseFields.length > 0 && (
        <Facts placement="stack" aria-label={t("revisionDetails")}>
          {proseFields.map((field) => (
            <MetadataListItem key={field.key} label={field.label}>
              {field.show(control, entries)}
            </MetadataListItem>
          ))}
        </Facts>
      )}
    </ContentStack>
  );
}

function RetirementEntry({ retirement }: { retirement: ControlRetirement }) {
  const { t } = useTranslation("controls-frameworks");
  return (
    <TimelineEntry
      icon="oc:retired"
      title={t("retired")}
      at={<DateText value={retirement.retiredAt} withTime />}
      by={[<MemberPerson key="by" person={retirement.retiredBy} inline />]}
    >
      {retirement.reason && <WrittenText as="p">{retirement.reason}</WrittenText>}
    </TimelineEntry>
  );
}

function RevisionEntry({
  revision,
  previous,
  entries,
}: {
  revision: ControlRevision;
  previous: Control | undefined;
  entries: readonly TestCatalogEntry[] | undefined;
}) {
  const { t } = useTranslation("controls-frameworks");
  const changes = renderedChanges(revision, previous, entries);
  const compared = revision.changes !== undefined || previous !== undefined;
  return (
    <TimelineEntry
      icon={revision.handover ? "oc:factOwner" : revision.revision === 1 ? "oc:add" : "oc:draft"}
      title={t("revisionNumber", { value: revision.revision })}
      at={<DateText value={revision.revisedAt} withTime />}
      by={[
        revision.revision === 1 && t("created"),
        revision.handover && t("handedOver"),
        <MemberPerson key="by" person={revision.revisedBy} inline />,
      ]}
      changes={changes.map((change) => ({ ...change, isProse: PROSE_FIELD_KEYS.has(change.key) }))}
      noChanges={revision.revision > 1 && compared ? t("noDefinitionFieldsChanged") : undefined}
      revision={revision.revision}
      full={<FullRevisionFacts control={revision} entries={entries} />}
    >
      {revision.handover && <WrittenText as="p">{revision.handover.reason}</WrittenText>}
    </TimelineEntry>
  );
}

export default function ControlHistory({
  access,
  controlId,
  onAccessError,
}: {
  access: WorkspaceAccess;
  controlId: string;
  onAccessError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const { state, paging, retry, loadOlder } = useControlHistory(access, controlId, onAccessError);
  const [catalogEntries, setCatalogEntries] = useState<readonly TestCatalogEntry[] | undefined>(undefined);
  useEffect(() => {
    setCatalogEntries(undefined);
  }, [access.workspaceId, access.memberId, access.role]);
  const needsCatalog = state.kind === "ready" && hasAutomatedRuleReference(state.revisions);

  const reviews = useQuery({
    queryKey: [...controlReviewKeys.control(access, controlId), "history-summary"] as const,
    queryFn: ({ signal }) => listControlReviews(access, controlId, null, withRequestTimeout(signal)),
    retry: false,
  });
  const retirement = state.kind === "ready" ? state.revisions[0]?.retirement ?? null : null;
  const recordedReviews = reviews.data?.reviews ?? [];

  return (
    <>
      <Region title={t("revisionHistory")} level={sectionLevel} headingId="control-history-heading">
        {needsCatalog && (
          <RuleCatalogLoader
            key={`${access.workspaceId}:${access.memberId}:${access.role}`}
            access={access}
            onAccessError={onAccessError}
            onEntries={setCatalogEntries}
          />
        )}
        {state.kind === "loading" && (
          <RegionSkeleton label={t("loadingRevisionHistory")} rows={2} />
        )}
        {state.kind === "error" && (
          <PageFailure
            kind="load"
            title={t("couldNotLoadRevisionHistory")}
            onRetry={retry}
          />
        )}
        {state.kind === "ready" && (
          <>
            {!state.revisions.length ? (
              <EmptyState
                headingLevel={subsectionLevel}
                variant="first-use"
                placement="region"
                hint={t("savedRevisionsAppearHereAfterThisControlIs")}
              >
                {t("noRevisionsRecorded")}
              </EmptyState>
            ) : (
              <Timeline aria-label={t("controlRevisions")}>
                {retirement && <RetirementEntry key="retired" retirement={retirement} />}
                {state.revisions.map((revision) => (
                  <RevisionEntry
                    key={revision.revision}
                    revision={revision}
                    previous={state.revisions.find(({ revision: number }) => number === revision.revision - 1)}
                    entries={catalogEntries}
                  />
                ))}
              </Timeline>
            )}
            {paging === "error" && (
              <PageFailure
                kind="load"
                title={t("couldNotLoadOlderRevisions")}
                onRetry={() => void loadOlder()}
              />
            )}
            {state.nextBefore && paging !== "error" && (
              <Actions>
                <Button
                  label={t("loadOlderRevisions")}
                  variant="secondary"
                  isLoading={paging === "loading"}
                  onClick={() => void loadOlder()}
                />
              </Actions>
            )}
          </>
        )}
      </Region>
      {recordedReviews.length > 0 && (
        <Region title={t("reviewHistory")} level={sectionLevel} headingId="control-history-reviews-heading">
          <Rows aria-label={t("recordedReviewHistory")}>
            {recordedReviews.map((review) => (
              <ListItem
                key={review.id}
                label={<LifecycleText kind="control_review" state={review.outcome} />}
                description={(
                  <TightStack>
                    <InlineFacts
                      items={[
                        <bdi key="by">{personInSentence(review.reviewedBy)}</bdi>,
                        <DateText key="at" value={review.reviewedAt} withTime />,
                        t("revision12", { value: review.revision, second: review.resultRevision ? ` → ${review.resultRevision}` : "" }),
                      ]}
                    />
                    <WrittenText as="p">{review.note}</WrittenText>
                  </TightStack>
                )}
              />
            ))}
          </Rows>
        </Region>
      )}
    </>
  );
}
