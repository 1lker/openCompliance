import { formatCount } from "../i18n/incidents-actions-registers";
import { checklistItems } from "./constants";
import { Trans, useTranslation } from "react-i18next";
import { reopenStateOptions, stateOptions } from "./forms/SingleFactDialogs";
import { RecordStatusSelect } from "../ui/status/RecordStatusSelect";
import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMutation } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isScopeKind, scopeKinds } from "../program-scope/transport";
import { riskRecordHref } from "../risk-register/route";
import { workspaceHref } from "../routes/paths";
import { documentName } from "../shared/documentName";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useIsNarrow } from "../ui/breakpoints";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  DetailRegion,
  type FactItem,
  Facts,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  NestedWorkItemRow,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TabPanel,
  TightStack,
  Timeline,
  TimelineEntry,
} from "../ui/layout";
import type { GroupTone } from "../ui/layout/GroupMark";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { RecordText, RecordTexts } from "../ui/layout/RecordTexts";
import { OutcomeBody, OutcomeSection } from "../ui/layout/OutcomePanel";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { MANAGE_INCIDENTS_REQUIRES, meets } from "../workspace-session/capabilities";
import {
  activityKindLabel,
  ART34_EXEMPTION_LABELS,
  BREACH_CIA_LABELS,
  BREACH_RISK_LABELS,
  BreachClockText,
  CSF_FUNCTION_LABELS,
  DEFAULT_ART33_CHECKLIST,
  DEFAULT_ART34_CHECKLIST,
  INCIDENT_KIND_LABELS,
  INCIDENT_STATE_LABELS,
  IncidentSeverityMark,
  IncidentStateText,
  NOTIFICATION_DECISION_LABELS,
  PROCESSING_ROLE_LABELS,
  TIMELINE_KIND_ICONS,
  TIMELINE_KIND_LABELS,
} from "./display";
import { AuthorityReportDrawer } from "./reporting/AuthorityReportDrawer";
import { ReportingDutyDrawer } from "./reporting/ReportingDutyDrawer";
import { ReportingTab } from "./reporting/ReportingTab";
import { isDutyShown, lawName, type ReportingTarget } from "./reporting/words";
import {
  ApproveExerciseDialog,
  BreachAssessmentDrawer,
  CloseIncidentDrawer,
  ExerciseRecordDrawer,
  IncidentFormDrawer,
  IncidentLinksDrawer,
  CompleteFollowUpDialog,
  SingleFactDialogs,
  TimelineEntryDrawer,
  type SingleFactAction,
} from "./forms";
import { ExerciseTab } from "./IncidentExercise";
import { INCIDENT_TIMELINE_ID, IncidentOpenPoints, IncidentOutcome } from "./IncidentOutcome";
import { IncidentLinkedPeek, type LinkedRecordTarget } from "./IncidentLinkedPeek";
import {
  useIncidentActivityPage,
  useIncidentCacheSync,
  useIncidentDetail,
  useIncidentTimelinePage,
} from "./queries";
import {
  buildIncidentDetailSearch,
  incidentDetailHref,
  incidentsBreadcrumbHref,
  parseIncidentDetailRoute,
  type IncidentTab,
} from "./route";
import { unpinIncidentFromEngagement } from "./transport";
import {
  isBreachKind,
  type BreachAssessment,
  type IncidentActivityEvent,
  type IncidentDetail,
  type IncidentFollowUp,
  type IncidentSettings,
  type IncidentTimelineEntry,
  type ChecklistItemDefinition,
  type NotificationDecision,
} from "./types";
import { timelineText } from "./timelineText";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { RecordNotFound } from "../ui/states";

type DetailDrawer = "edit" | "links" | "timeline" | "breach" | "close" | "exercise" | null;

function cleanChecklistLabel(label: string): string {
  return label.trim().replace(/\.+$/, "");
}

/** One step of a notification checklist: its mark stands level with the first line of its text. */
function BreachChecklistItem({ item, isDone }: { item: ChecklistItemDefinition; isDone: boolean }) {
  const { t } = useTranslation("shell-home");
  return (
    <ProofRow
      tone={isDone ? "good" : "idle"}
      title={<>{cleanChecklistLabel(item.label)}<VisuallyHidden>{` · ${t(isDone ? "home.done" : "home.notStarted")}`}</VisuallyHidden></>}
      state={item.citation || undefined}
    />
  );
}

function TimelineEntryRow({ entry }: { entry: IncidentTimelineEntry }) {
  const { t } = useTranslation("incidents-actions-registers");
  return (
    <TimelineEntry
      icon={TIMELINE_KIND_ICONS[entry.entryKind]}
      title={timelineText(entry.summary)}
      at={<DateText value={entry.occurredAt} withTime />}
      by={[
        <Person key="author" person={entry.author} inline />,
        TIMELINE_KIND_LABELS[entry.entryKind],
        entry.csfFunction ? t("phase", { value: CSF_FUNCTION_LABELS[entry.csfFunction] }) : false,
      ]}
    >
      {entry.redacted ? (
        <Text color="secondary">{t("redactedForAuditReview")}</Text>
      ) : entry.body ? (
        <WrittenText as="p">{timelineText(entry.body)}</WrittenText>
      ) : null}
    </TimelineEntry>
  );
}

function TimelineTab({
  access,
  incident,
  canManage,
  onAddEntry,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incident: IncidentDetail;
  canManage: boolean;
  onAddEntry: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [cursors, setCursors] = useState<string[]>([]);
  const activeCursor = cursors.at(-1) ?? null;
  const pagedQuery = useIncidentTimelinePage(
    access,
    incident.id,
    activeCursor,
    cursors.length > 0,
    onAccessChange,
  );

  const entries = cursors.length === 0 ? incident.timeline : (pagedQuery.data?.entries ?? []);
  const nextBefore = cursors.length === 0 ? incident.timelineNextBefore : (pagedQuery.data?.nextBefore ?? null);
  const pageNumber = cursors.length + 1;

  function goToPage(target: number) {
    if (target > pageNumber && nextBefore) {
      setCursors([...cursors, nextBefore]);
    } else if (target < pageNumber) {
      setCursors(cursors.slice(0, Math.max(target - 1, 0)));
    }
  }

  return (
    <ContentStack>
      {cursors.length > 0 && pagedQuery.isError && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadOlderTimelineEntries")}
          onRetry={pagedQuery.retry}
        />
      )}
      {cursors.length > 0 && pagedQuery.isLoading ? (
        <RegionSkeleton label={t("loadingTimelineEntries")} rows={2} />
      ) : entries.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title={t("noTimelineEntriesYet")}
          description={t("recordDetectionContainmentAssessmentAndRecoveryMilestones")}
          actions={canManage && incident.state !== "closed"
            ? <Button label={t("addTimelineEntry")} variant="secondary" onClick={onAddEntry} />
            : undefined}
        />
      ) : (
        <Timeline aria-label={t("incidentTimeline")}>
          {entries.map((entry) => <TimelineEntryRow key={entry.id} entry={entry} />)}
        </Timeline>
      )}
      {(pageNumber > 1 || nextBefore !== null) && (
        <Pager
          label={t("timelinePages")}
          page={pageNumber}
          pageSize={REGISTER_PAGE_SIZE}
          itemCount={entries.length}
          hasMore={nextBefore !== null}
          isDisabled={pagedQuery.isFetching}
          onChange={goToPage}
        />
      )}
    </ContentStack>
  );
}

/** How a notification decision stands in the list: only a decision to notify asks for care until it is sent. */
const DECISION_TONES: Record<NotificationDecision, GroupTone> = { pending: "neutral", notify: "attention", not_required: "idle" };

function AssessmentTexts({ items, redacted }: { items: readonly FactItem[]; redacted?: string }) {
  return (
    <TightStack>
      {items.length > 0 && (
        <RecordTexts>{items.map((item) => <RecordText key={item.label} label={item.label}>{item.value}</RecordText>)}</RecordTexts>
      )}
      {redacted && <Text color="secondary">{redacted}</Text>}
    </TightStack>
  );
}

function BreachAssessmentTab({
  assessment,
  settings,
  canManage,
  onUpdate,
}: {
  assessment: BreachAssessment | null;
  settings?: IncidentSettings;
  canManage: boolean;
  onUpdate: () => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const art33Items = checklistItems(settings?.art33Checklist, DEFAULT_ART33_CHECKLIST);
  const art34Items = checklistItems(settings?.art34Checklist, DEFAULT_ART34_CHECKLIST);

  if (!assessment) {
    return (
      <Region title={t("breachAssessment")}>
        <EmptyState
          isCompact
          headingLevel={3}
          title={t("noBreachAssessmentRecordedYet")}
          actions={canManage ? <Button label={t("updateAssessment")} variant="secondary" onClick={onUpdate} /> : undefined}
        />
      </Region>
    );
  }

  const redacted = assessment.restrictedFieldsRedacted;
  const art33Checked = new Set(assessment.art33Checklist);
  const art34Checked = new Set(assessment.art34Checklist);
  const showProcessorField = assessment.processingRole === "processor" || assessment.processingRole === "both";

  const subjectsSummary = redacted
    ? t("redactedForAuditReview")
    : [
      assessment.dataSubjectCategories.join(", "),
      assessment.approximateDataSubjects !== null ? t("approx", { approximateDataSubjects: formatCount(assessment.approximateDataSubjects) }) : null,
    ].filter(Boolean).join(" · ") || null;

  const recordsSummary = redacted
    ? t("redactedForAuditReview")
    : [
      assessment.personalDataCategories.join(", "),
      assessment.approximateRecords !== null ? t("approxRecords", { approximateRecords: formatCount(assessment.approximateRecords) }) : null,
    ].filter(Boolean).join(" · ") || null;

  const scopeFactItems: FactItem[] = [
    {
      label: t("awarenessTime"),
      value: assessment.awareAt
        ? <DateText value={assessment.awareAt} withTime />
        : <Text color="secondary">{t("notSet")}</Text>,
    },
    {
      label: t("processingRole"),
      value: <Text>{PROCESSING_ROLE_LABELS[assessment.processingRole]}</Text>,
    },
    ...(assessment.breachTypes.length > 0 ? [{
      label: t("affectedSecurityArea"),
      value: <Text>{assessment.breachTypes.map((item) => BREACH_CIA_LABELS[item]).join(", ")}</Text>,
    }] : []),
    ...(assessment.riskToIndividuals ? [{
      label: t("riskToPeople"),
      value: <Text>{BREACH_RISK_LABELS[assessment.riskToIndividuals]}</Text>,
    }] : []),
    ...(showProcessorField ? [{
      label: t("controllerInformed"),
      value: assessment.processorControllerInformedAt
        ? <DateText value={assessment.processorControllerInformedAt} withTime />
        : <Text color="secondary">{t("notNotifiedYet")}</Text>,
    }] : []),
  ];

  const authoritySummaryItems: FactItem[] = [
    ...(assessment.authorityDecidedBy || assessment.authorityDecidedAt ? [{
      label: t("lastDecidedBy"),
      value: (
        <InlineFacts tone="body" items={[
          assessment.authorityDecidedBy && <Person key="by" person={assessment.authorityDecidedBy} inline />,
          assessment.authorityDecidedAt && <DateText key="at" value={assessment.authorityDecidedAt} withTime />,
        ]} />
      ),
    }] : []),
    ...(assessment.authorityNotifiedAt || assessment.authorityNotificationDecision === "notify" ? [{
      label: t("notifiedAt"),
      value: assessment.authorityNotifiedAt
        ? <DateText value={assessment.authorityNotifiedAt} withTime />
        : <Text color="secondary">{t("notNotifiedYet")}</Text>,
    }] : []),
    ...(!redacted && assessment.authorityNotificationRef ? [{
      label: t("notificationReference"),
      value: <MachineText>{assessment.authorityNotificationRef}</MachineText>,
    }] : []),
    ...(!redacted && assessment.phasedUpdateRefs.length > 0 ? [{
      label: t("phasedUpdateReferences"),
      value: <MachineText>{assessment.phasedUpdateRefs.join(", ")}</MachineText>,
    }] : []),
  ];

  const authorityProseItems: FactItem[] = [
    ...(!redacted && assessment.authorityDecisionReasoning ? [{
      label: t("reasoning"),
      value: <WrittenText>{assessment.authorityDecisionReasoning}</WrittenText>,
    }] : []),
    ...((assessment.clockState === "notified_late" || (!redacted && assessment.delayReason)) ? [{
      label: t("reasonForDelay"),
      value: redacted
        ? <Text color="secondary">{t("redactedForAuditReview")}</Text>
        : assessment.delayReason
          ? <WrittenText>{assessment.delayReason}</WrittenText>
          : <StatusMark form="attention" label={t("required")} detail={t("whenNotifiedPast72Hours")} />,
    }] : []),
  ];

  const dataSubjectSummaryItems: FactItem[] = [
    ...(assessment.dataSubjectsDecidedBy || assessment.dataSubjectsDecidedAt ? [{
      label: t("lastDecidedBy"),
      value: (
        <InlineFacts tone="body" items={[
          assessment.dataSubjectsDecidedBy && <Person key="by" person={assessment.dataSubjectsDecidedBy} inline />,
          assessment.dataSubjectsDecidedAt && <DateText key="at" value={assessment.dataSubjectsDecidedAt} withTime />,
        ]} />
      ),
    }] : []),
    ...(assessment.dataSubjectsNotifiedAt || assessment.dataSubjectsNotificationDecision === "notify" ? [{
      label: t("notifiedAt"),
      value: assessment.dataSubjectsNotifiedAt
        ? <DateText value={assessment.dataSubjectsNotifiedAt} withTime />
        : <Text color="secondary">{t("notNotifiedYet")}</Text>,
    }] : []),
    ...(assessment.dataSubjectsExemptionBasis ? [{
      label: t("notificationExemption"),
      value: <Text>{ART34_EXEMPTION_LABELS[assessment.dataSubjectsExemptionBasis]}</Text>,
    }] : []),
  ];

  const dataSubjectProseItems: FactItem[] = !redacted && assessment.dataSubjectsDecisionReasoning
    ? [{ label: t("reasoning"), value: <WrittenText>{assessment.dataSubjectsDecisionReasoning}</WrittenText> }]
    : [];

  const hasImpactDetails = !redacted && Boolean(
    subjectsSummary
    || recordsSummary
    || assessment.dpoContact
    || assessment.likelyConsequences
    || assessment.measuresTaken,
  );

  const impactShortItems: FactItem[] = hasImpactDetails
    ? [
      {
        label: t("dataSubjects"),
        value: subjectsSummary
          ? <Text>{subjectsSummary}</Text>
          : <Text color="secondary">{t("notSet")}</Text>,
      },
      {
        label: t("personalDataRecords"),
        value: recordsSummary
          ? <Text>{recordsSummary}</Text>
          : <Text color="secondary">{t("notSet")}</Text>,
      },
      ...(assessment.dpoContact ? [{ label: t("dpoOrContactPoint"), value: <Text>{assessment.dpoContact}</Text> }] : []),
    ]
    : [];

  const authorityItems = [...authoritySummaryItems, ...authorityProseItems];
  const dataSubjectItems = [...dataSubjectSummaryItems, ...dataSubjectProseItems];
  const assessmentItems: FactItem[] = [
    ...scopeFactItems,
    ...(hasImpactDetails ? impactShortItems : [{
      label: t("affectedPeopleAndData"),
      value: <Text color="secondary">{redacted ? t("redactedForAuditReview") : t("notRecorded")}</Text>,
    }]),
    ...(!redacted && assessment.likelyConsequences
      ? [{ label: t("likelyConsequences"), value: <WrittenText>{assessment.likelyConsequences}</WrittenText> }] : []),
    ...(!redacted && assessment.measuresTaken
      ? [{ label: t("measuresTaken"), value: <WrittenText>{assessment.measuresTaken}</WrittenText> }] : []),
  ];

  return (
    <>
      <Region
        title={t("notifications")}
        actions={canManage ? <Button label={t("updateAssessment")} variant="secondary" onClick={onUpdate} /> : undefined}
      >
        <ProofList label={t("notifications")}>
          <ProofRow
            tone={DECISION_TONES[assessment.authorityNotificationDecision]}
            title={t("supervisoryAuthorityNotification")}
            state={NOTIFICATION_DECISION_LABELS[assessment.authorityNotificationDecision]}
            detail={t("gdprArt331And335")}
            body={authorityItems.length > 0 || redacted ? (
              <AssessmentTexts items={authorityItems} redacted={redacted ? t("restrictedReasoningAndNotificationReferencesAreRedacted") : undefined} />
            ) : undefined}
          />
          <ProofRow
            tone={DECISION_TONES[assessment.dataSubjectsNotificationDecision]}
            title={t("dataSubjectNotification")}
            state={NOTIFICATION_DECISION_LABELS[assessment.dataSubjectsNotificationDecision]}
            detail={t("gdprArt34")}
            body={dataSubjectItems.length > 0 || redacted ? (
              <AssessmentTexts items={dataSubjectItems} redacted={redacted ? t("restrictedDecisionReasoningIsRedactedForAudit") : undefined} />
            ) : undefined}
          />
        </ProofList>
      </Region>

      <Region title={t("notificationClockAndScope")}>
        <AssessmentTexts items={assessmentItems} />
      </Region>

      <Region
        title={t("authorityNotificationChecklist")}
        meta={t("gdprArt33OfComplete", { size: formatCount(art33Checked.size), length: formatCount(art33Items.length) })}
      >
        <ProofList label={t("gdprArticle33Checklist")}>
          {art33Items.map((item) => <BreachChecklistItem key={item.id} item={item} isDone={art33Checked.has(item.id)} />)}
        </ProofList>
      </Region>

      <Region title={t("dataSubjectNoticeChecklist")} meta={t("gdprArt34OfComplete", { size: formatCount(art34Checked.size), length: formatCount(art34Items.length) })}>
        <ProofList label={t("gdprArticle34Checklist")}>
          {art34Items.map((item) => <BreachChecklistItem key={item.id} item={item} isDone={art34Checked.has(item.id)} />)}
        </ProofList>
      </Region>
    </>
  );
}

function DetailsTab({
  incident,
  canManage,
  redacted,
  unpinningId,
  onEditLinks,
  onOpenLinkedPeek,
  onUnpinEngagement,
  onCompleteFollowUp,
}: {
  incident: IncidentDetail;
  canManage: boolean;
  redacted: boolean;
  unpinningId: string | null;
  onEditLinks: () => void;
  onOpenLinkedPeek: (target: LinkedRecordTarget) => void;
  onUnpinEngagement: (engagementId: string) => void;
  onCompleteFollowUp: (followUp: IncidentFollowUp) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  // Two columns on a phone would leave a linked record's title half the line.
  const narrow = useIsNarrow();
  function linkClickHandler(target: LinkedRecordTarget) {
    return (event: MouseEvent) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
      event.preventDefault();
      onOpenLinkedPeek(target);
    };
  }

  const recordLinkItems: FactItem[] = [
    ...(incident.affectedSystems.length > 0 ? [{
      label: t("affectedSystems"),
      value: (
        <ItemLines>
          {incident.affectedSystems.map((system) => (
            <InlineFacts
              key={system.id}
              tone="body"
              items={[
                canManage ? (
                  <Link
                    key="name"
                    href={workspaceHref("program-scope", { entry: system.id })}
                    color="inherit"
                    onClick={linkClickHandler({ kind: "scope", id: system.id, title: system.name })}
                  >
                    {system.name}
                  </Link>
                ) : system.name,
                isScopeKind(system.kind) && <Text key="kind" type="supporting" color="secondary">{scopeKinds[system.kind]}</Text>,
              ]}
            />
          ))}
        </ItemLines>
      ),
    }] : []),
    ...(incident.linkedControls.length > 0 ? [{
      label: t("linkedControls"),
      value: (
        <ItemLines>
          {incident.linkedControls.map((control) => (
            canManage ? (
              <Link
                key={control.id}
                href={workspaceHref("controls", { control: control.id })}
                color="inherit"
                onClick={linkClickHandler({ kind: "control", id: control.id, title: control.title })}
              >
                {control.title}
              </Link>
            ) : (
              <Text key={control.id}>{control.title}</Text>
            )
          ))}
        </ItemLines>
      ),
    }] : []),
    ...(incident.linkedRisks.length > 0 ? [{
      label: t("linkedRisks"),
      value: (
        <ItemLines>
          {incident.linkedRisks.map((risk) => (
            canManage ? (
              <Link
                key={risk.id}
                href={riskRecordHref(risk.id)}
                color="inherit"
                onClick={linkClickHandler({ kind: "risk", id: risk.id, title: risk.title })}
              >
                {risk.title}
              </Link>
            ) : (
              <Text key={risk.id}>{risk.title}</Text>
            )
          ))}
        </ItemLines>
      ),
    }] : []),
    ...(incident.linkedDocuments.length > 0 ? [{
      label: t("linkedEvidence"),
      value: (
        <ItemLines>
          {incident.linkedDocuments.map((doc) => (
            canManage ? (
              <Link
                key={doc.id}
                href={workspaceHref("evidence", { section: "documents", document: doc.id })}
                color="inherit"
                onClick={linkClickHandler({ kind: "document", id: doc.id, title: documentName(doc.title) })}
              >
                {documentName(doc.title)}
              </Link>
            ) : (
              <Text key={doc.id}>{documentName(doc.title)}</Text>
            )
          ))}
        </ItemLines>
      ),
    }] : []),
  ];

  const hasAnyLinks = recordLinkItems.length > 0 || incident.engagements.length > 0;
  const canEditLinks = canManage && incident.state !== "closed";

  const closingMetadataItems: FactItem[] = [
    { label: t("reported"), value: <DateText value={incident.reportedAt} withTime /> },
    ...(incident.containedAt ? [{ label: t("contained"), value: <DateText value={incident.containedAt} withTime /> }] : []),
    ...(incident.resolvedAt ? [{ label: t("resolved"), value: <DateText value={incident.resolvedAt} withTime /> }] : []),
    ...(incident.closedAt ? [{ label: t("closed"), value: <DateText value={incident.closedAt} withTime /> }] : []),
  ];

  // The closing review reads as headed regions in the order it was written: why it happened, what was done, what was
  // learned. A reviewer of a redacted closed incident still sees that the root cause and lessons exist.
  const hasClosingReview = incident.state === "closed" || Boolean(incident.correctiveActions);
  const redactedText = <Text color="secondary">{t("redactedForAuditReview")}</Text>;
  const closingProse: { title: string; text: ReactNode }[] = [
    ...(redacted && hasClosingReview
      ? [{ title: t("rootCause"), text: redactedText }]
      : incident.rootCause
        ? [{ title: t("rootCause"), text: <WrittenText>{incident.rootCause}</WrittenText> }]
        : []),
    ...(incident.correctiveActions
      ? [{ title: t("correctiveActions"), text: <WrittenText>{incident.correctiveActions}</WrittenText> }]
      : []),
    ...(redacted && hasClosingReview
      ? [{ title: t("lessonsLearned"), text: redactedText }]
      : incident.lessonsLearned
        ? [{ title: t("lessonsLearned"), text: <WrittenText>{incident.lessonsLearned}</WrittenText> }]
        : []),
  ];

  return (
    <>
      {incident.description.trim() && (
        <DetailRegion title={t("description")}>
          <WrittenText>{incident.description}</WrittenText>
        </DetailRegion>
      )}

      {closingProse.map((item) => (
        <DetailRegion key={item.title} title={item.title}>{item.text}</DetailRegion>
      ))}

      {/* DESIGN-GATE check 6: each nested follow-up item is a NestedWorkItemRow. */}
      {incident.followUpItems.length > 0 && (
        <Region
          title={t("followUpItems")}
          meta={t("item", { count: incident.followUpItems.length, length: formatCount(incident.followUpItems.length) })}
        >
          <Rows aria-label={t("followUpItems")}>
            {incident.followUpItems.map((item) => (
              <ListItem
                key={item.id}
                label={<Text>{item.title}</Text>}
                description={(
                  <NestedWorkItemRow
                    state={(
                      <RegisterLifecycle
                        kind="remediation"
                        state={item.status === "completed" ? "closed" : "open"}
                      />
                    )}
                    person={(
                      <Person
                        person={item.owner}
                        secondary={t("owner")}
                        operator={item.ownerActive ? undefined : false}
                        inline
                      />
                    )}
                    due={item.status === "open" ? (
                      <DueText
                        date={item.dueOn}
                        state={item.overdue ? "overdue" : "none"}
                        prefix={t("due")}
                      />
                    ) : item.completedAt ? (
                      <Text type="supporting" color="secondary"><Trans ns="incidents-actions-registers" i18nKey="completed" components={{ date: <DateText value={item.completedAt} /> }} /></Text>
                    ) : undefined}
                    menu={canManage && item.status === "open" ? (
                      <MoreMenu
                        label={t("moreActionsForRecord", { title: item.title })}
                        alignment="end"
                        items={[
                          {
                            id: "complete",
                            label: t("markCompleted"),
                            onClick: () => onCompleteFollowUp(item),
                          },
                        ]}
                      />
                    ) : undefined}
                  >
                    {item.completionNote && (
                      <Text type="supporting" color="secondary">{item.completionNote}</Text>
                    )}
                  </NestedWorkItemRow>
                )}
              />
            ))}
          </Rows>
        </Region>
      )}

      {hasAnyLinks && (
        <Region
          title={t("affectedSystemsAndLinks")}
          actions={canEditLinks
            ? <Button label={t("editLinks")} variant="secondary" onClick={onEditLinks} />
            : undefined}
        >
          <ContentStack>
            {recordLinkItems.length > 0 && <Facts placement={narrow ? "stack" : "page"} items={recordLinkItems} />}
            {incident.engagements.length > 0 && (
              <Facts
                placement="stack"
                items={[
                  {
                    label: t("auditEngagements"),
                    value: (
                      <TightStack>
                        {incident.engagements.map((pin) => (
                          <InlineRow key={pin.engagementId} justify="between">
                            <ItemLines>
                              <Link href={workspaceHref("engagements", { engagement: pin.engagementId })} color="inherit">
                                {pin.title}
                              </Link>
                              <Text type="supporting" color="secondary">
                                <Trans ns="incidents-actions-registers" i18nKey="pinDetails"
                                  values={{ visibility: pin.redactRestrictedFields ? t("restrictedFieldsRedacted") : t("fullRecordShared") }}
                                  components={{ date: <DateText value={pin.pinnedAt} withTime /> }} />
                              </Text>
                            </ItemLines>
                            {canManage && (
                              <MoreMenu
                                label={t("moreActionsForRecord", { title: pin.title })}
                                alignment="end"
                                isDisabled={unpinningId === pin.engagementId}
                                items={[
                                  {
                                    id: "unpin",
                                    label: t("removeFromEngagement"),
                                    variant: "destructive",
                                    onClick: () => onUnpinEngagement(pin.engagementId),
                                  },
                                ]}
                              />
                            )}
                          </InlineRow>
                        ))}
                      </TightStack>
                    ),
                  },
                ]}
              />
            )}
          </ContentStack>
        </Region>
      )}

      <Region title={t("incidentDates")}>
        <Facts placement="page" items={closingMetadataItems} />
      </Region>
    </>
  );
}

function ActivityTab({
  access,
  incidentId,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incidentId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [cursors, setCursors] = useState<string[]>([]);
  const activeCursor = cursors.at(-1) ?? null;
  const query = useIncidentActivityPage(access, incidentId, activeCursor, true, onAccessChange);
  const page = query.data;
  const events = page?.events ?? [];
  const pageNumber = cursors.length + 1;

  const narrowColumns: TableColumn<IncidentActivityEvent>[] = [{
    key: "event",
    header: t("event"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (event) => (
      <ItemLines>
        <Text>
          {activityKindLabel(event.kind)}
          {event.auditEngagementTitle ? ` · ${event.auditEngagementTitle}` : ""}
        </Text>
        <InlineRow>
          <Person person={event.member} inline />
          <Text type="supporting" color="secondary"><Trans ns="incidents-actions-registers" i18nKey="activityDate" components={{ date: <DateText value={event.recordedAt} withTime /> }} /></Text>
        </InlineRow>
      </ItemLines>
    ),
  }];

  const desktopColumns: TableColumn<IncidentActivityEvent>[] = [
    {
      key: "time",
      header: t("time"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (event) => <DateText value={event.recordedAt} withTime />,
    },
    {
      key: "actor",
      header: t("actor"),
      width: proportional(2, { minWidth: 0 }),
      renderCell: (event) => <Person person={event.member} />,
    },
    {
      key: "action",
      header: t("action"),
      width: proportional(3, { minWidth: 0 }),
      renderCell: (event) => (
        <Text>
          {activityKindLabel(event.kind)}
          {event.auditEngagementTitle ? ` · ${event.auditEngagementTitle}` : ""}
        </Text>
      ),
    },
  ];

  return (
    <ContentStack>
      {query.isError && (
        page ? (
          <PageFailure
            kind="refresh"
            announcement="alert"
            title={t("activityCouldNotBeRefreshed")}
            description={query.loadedAt ? undefined : t("showingTheLastLoadedEvents")}
            loadedAt={query.loadedAt || undefined}
            onRetry={query.retry}
          />
        ) : (
          <PageFailure
            kind="load"
            title={t("activityCouldNotBeLoaded")}
            onRetry={query.retry}
          />
        )
      )}
      {!page && query.isLoading ? (
        <RegionSkeleton label={t("loadingActivity")} rows={2} />
      ) : events.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={2}
          title={t("noActivityRecordedYet")}
          description={t("changesAndAuditReadsForThisIncident")}
        />
      ) : (
        <RegisterTable
          kind="log"
          aria-label={t("incidentActivity")}
          aria-busy={query.isFetching}
          data={events}
          idKey="id"
          columns={desktopColumns}
          narrowColumns={narrowColumns}
          verticalAlign="middle"
          pagination={(pageNumber > 1 || page?.nextBefore !== null) ? (
            <Pager
              label={t("activityPages")}
              page={pageNumber}
              pageSize={REGISTER_PAGE_SIZE}
              itemCount={events.length}
              hasMore={page?.nextBefore !== null}
              isDisabled={query.isFetching}
              onChange={(target) => {
                if (target > pageNumber && page?.nextBefore) setCursors([...cursors, page.nextBefore]);
                else if (target < pageNumber) setCursors(cursors.slice(0, Math.max(target - 1, 0)));
              }}
            />
          ) : undefined}
        />
      )}
    </ContentStack>
  );
}

export default function IncidentDetailPage({
  access,
  incidentId,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incidentId: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const route = useMemo(() => parseIncidentDetailRoute(search), [search]);
  const toast = useActionToast();
  const canManage = meets(access, MANAGE_INCIDENTS_REQUIRES);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const { syncSavedIncident, syncAfterTimelineAppend, syncAfterFollowUpChange } = useIncidentCacheSync(access);

  const detail = useIncidentDetail(access, incidentId, onAccessChange);
  const incident = detail.data?.incident ?? null;
  const settings = detail.data?.settings;
  const activity = useIncidentActivityPage(access, incidentId, null, Boolean(incident), onAccessChange).data;

  const [drawer, setDrawer] = useState<DetailDrawer>(null);
  const [linkedPeek, setLinkedPeek] = useState<LinkedRecordTarget | null>(null);
  const [nextState, setNextState] = useState<(typeof stateOptions)[number]["value"]>();
  const [singleFact, setSingleFact] = useState<SingleFactAction | null>(null);
  const [completingFollowUp, setCompletingFollowUp] = useState<IncidentFollowUp | null>(null);
  const [unpinningId, setUnpinningId] = useState<string | null>(null);
  const [approvingExercise, setApprovingExercise] = useState(false);
  const [reporting, setReporting] = useState<ReportingTarget | null>(null);

  function openDrawer(next: DetailDrawer) {
    if (next !== null) setLinkedPeek(null);
    setDrawer(next);
  }

  function openSingleFact(next: SingleFactAction, target?: typeof nextState) {
    setNextState(target);
    setLinkedPeek(null);
    setSingleFact(next);
  }

  function openReporting(next: ReportingTarget) {
    setLinkedPeek(null);
    setReporting(next);
  }

  function openCompleteFollowUp(followUp: IncidentFollowUp) {
    setLinkedPeek(null);
    setCompletingFollowUp(followUp);
  }

  useRecordTitle(incident ? `${incident.reference} · ${incident.title}` : undefined);

  const loadedId = incident?.id;
  useEffect(() => {
    if (loadedId) headingRef.current?.focus();
  }, [loadedId]);

  const unpinMutation = useMutation({
    mutationFn: (engagementId: string) => unpinIncidentFromEngagement(access, incidentId, engagementId),
    onMutate: (engagementId) => setUnpinningId(engagementId),
    onSuccess: (response) => {
      setUnpinningId(null);
      syncSavedIncident(response.incident);
      toast.done(t("removedFromEngagement"));
    },
    onError: (failure) => {
      setUnpinningId(null);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) return;
      toast.failed(t("couldNotRemoveIncidentFromEngagement"));
    },
  });

  const backHref = incidentsBreadcrumbHref(route.from);
  const crumbs = (current: string) => (
    <Breadcrumbs label={t("incidentNavigation")}>
      <BreadcrumbItem href={backHref}>{t("incidents")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.unavailable) {
    return (
      <Page type="record" title={t("incident")} breadcrumbs={crumbs(t("unavailable"))}>
        <PageUnavailable back={{ href: backHref, label: t("backToIncidents") }} />
      </Page>
    );
  }

  if (detail.notFound) {
    return (
      <Page type="record" title={t("incident")} breadcrumbs={crumbs(t("notFound"))}>
        <RecordNotFound title={t("incidentNotFound")} back={{ href: backHref, label: t("backToIncidents") }} />
      </Page>
    );
  }

  if (!incident) {
    if (detail.isError) {
      return (
        <Page type="record" title={t("incident")} breadcrumbs={crumbs(t("loadError"))}>
          <PageFailure
            kind="load"
            title={t("couldNotLoadIncident")}
            onRetry={detail.retry}
          />
        </Page>
      );
    }
    return (
      <PageSkeleton kind="record" label={t("loadingIncident")} hasSummary breadcrumbs={crumbs(t("loading"))} />
    );
  }

  const hasBreach = isBreachKind(incident.kind);
  const hasReporting = incident.reporting.some(isDutyShown);
  const activeTab: IncidentTab = (route.tab === "breach" && !hasBreach) || (route.tab === "reporting" && !hasReporting) || (route.tab === "exercise" && !incident.isExercise)
    ? "timeline"
    : route.tab;

  function selectTab(next: IncidentTab) {
    onNavigateSearch(buildIncidentDetailSearch(incidentId, next, route.from), { replace: true });
  }

  function handleSaved(saved: IncidentDetail, message: string) {
    setDrawer(null);
    setSingleFact(null);
    setApprovingExercise(false);
    setReporting(null);
    syncSavedIncident(saved);
    toast.done(message);
  }

  const closeLabel = incident.isExercise ? t("closeExercise") : t("closeIncident");
  const primaryAction = canManage && incident.state !== "closed"
    ? incident.state === "resolved"
      ? <Button label={closeLabel} variant="primary" onClick={() => openDrawer("close")} />
      : <Button data-create-action="true" label={t("addTimelineEntry")} variant="primary" onClick={() => openDrawer("timeline")} />
    : undefined;

  const hasAnyLinks = incident.affectedSystems.length > 0
    || incident.linkedControls.length > 0
    || incident.linkedRisks.length > 0
    || incident.linkedDocuments.length > 0
    || incident.engagements.length > 0;

  const menuItems: MoreMenuProps["items"] = canManage
    ? [
      ...(incident.state === "resolved"
        ? [{ id: "timeline", label: t("addTimelineEntry"), onClick: () => openDrawer("timeline") }]
        : []),
      ...(incident.state !== "closed"
        ? [
          { id: "edit", label: incident.isExercise ? t("editExercise") : t("editIncident"), onClick: () => openDrawer("edit") },
          ...(incident.isExercise
            ? [{
              id: "exercise",
              label: incident.exercise ? t("editExerciseRecord") : t("addExerciseRecord"),
              onClick: () => openDrawer("exercise"),
            }]
            : []),
          { id: "owner", label: t("changeOwner"), onClick: () => openSingleFact("owner") },
          { id: "severity", label: t("changeSeverity"), onClick: () => openSingleFact("severity") },
          {
            id: "breach",
            label: hasBreach ? t("updateBreachAssessment") : t("flagAsPersonalDataBreach"),
            onClick: () => openDrawer("breach"),
          },
          ...(!hasAnyLinks
            ? [{ id: "links", label: t("linkRecords"), onClick: () => openDrawer("links") }]
            : []),
        ]
        : []),
      // Offered on a closed incident too: a final report is often due weeks after it. A law shown in the tab has its action there.
      ...incident.reporting.filter((duty) => !isDutyShown(duty)).map((duty) => ({
        id: `reporting-${duty.law}`,
        label: t("reporting.countReports", { law: lawName(duty.law) }),
        onClick: () => openReporting({ law: duty.law }),
      })),
      { id: "engagement", label: t("pinToEngagement"), onClick: () => openSingleFact("engagement") },
    ]
    : [];

  const secondaryActions = menuItems.length > 0 ? (
    <PageHeaderMenu label={t("moreActionsForRecord", { title: incident.title })} items={menuItems} />
  ) : undefined;

  const summaryLine = [incident.reference, INCIDENT_KIND_LABELS[incident.kind], incident.isExercise ? t("exercise") : null]
    .filter(Boolean)
    .join(" · ");

  const recordRedacted = incident.breachAssessment?.restrictedFieldsRedacted === true
    || incident.breach?.restrictedFieldsRedacted === true
    || (!canManage && incident.engagements.some((pin) => pin.redactRestrictedFields));

  const notice = detail.isError ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title={t("incidentCouldNotBeRefreshed")}
      description={detail.loadedAt ? undefined : t("showingTheLastLoadedRecord")}
      loadedAt={detail.loadedAt || undefined}
      onRetry={detail.retry}
    />
  ) : recordRedacted ? (
    <ItemLines>
      <InlineRow>
        <Icon icon="info" size="sm" color="secondary" />
        <Text weight="semibold">{t("restrictedFieldsRedactedForAuditReview")}</Text>
      </InlineRow>
      <Text color="secondary">
        {t("sensitivePersonalDataBreachDetailsAndInternal")}</Text>
    </ItemLines>
  ) : undefined;

  const tabs = (
    <TabList
      role="tablist"
      value={activeTab}
      onChange={(value) => selectTab(value as IncidentTab)}
      aria-label={t("incidentSections")}
    >
      <Tab
        value="timeline"
        label={t("timeline")}
        panelId="incident-panel-timeline"
        endContent={<TabCount value={incident.timelineCount} />}
      />
      {incident.isExercise && <Tab value="exercise" label={t("exerciseResults")} panelId="incident-panel-exercise" />}
      {hasBreach && <Tab value="breach" label={t("breachAssessment")} panelId="incident-panel-breach" />}
      {hasReporting && <Tab value="reporting" label={t("reporting.tab")} panelId="incident-panel-reporting" />}
      <Tab value="details" label={t("details")} panelId="incident-panel-details" />
      <Tab
        value="activity"
        label={t("activity")}
        panelId="incident-panel-activity"
        endContent={<TabCount value={activity?.events.length} hasMore={Boolean(activity?.nextBefore)} />}
      />
    </TabList>
  );

  const breach = incident.breachAssessment ?? incident.breach;
  const facts = (
    <Facts
      placement="page"
      items={[
        { label: t("owner"), value: <Person person={incident.owner} operator={incident.ownerActive ? undefined : false} /> },
        { label: t("severity"), value: <IncidentSeverityMark severity={incident.severity} settings={settings} /> },
        { label: t("detected"), value: <DateText value={incident.detectedAt} withTime /> },
        { label: t("reporter"), value: <Person person={incident.reporter} emptyLabel={t("notSet")} /> },
        // Until the clock starts, the panel on the timeline tab already says that it has not.
        ...(hasBreach && !(activeTab === "timeline" && breach?.clockState === "unstarted")
          ? [{ label: t("label72HourDeadline"), value: <BreachClockText breach={breach} /> }]
          : []),
        ...(incident.affectedSystems.length > 0
          ? [{
            label: t("affectedSystems"),
            value: <Text>{t("systemCount", { count: incident.affectedSystems.length, length: formatCount(incident.affectedSystems.length) })}</Text>,
          }]
          : []),
      ]}
    />
  );

  const overlays = (
    <>
      {canManage && (
        <IncidentLinkedPeek
          access={access}
          target={drawer === null && singleFact === null && completingFollowUp === null && !approvingExercise && reporting === null ? linkedPeek : null}
          onClose={() => setLinkedPeek(null)}
          onAccessChange={onAccessChange}
        />
      )}

      <OverlayPresence value={canManage && drawer === "edit"}>
        <IncidentFormDrawer
          access={access}
          isOpen
          incident={incident}
          settings={settings}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer === "links"}>
        <IncidentLinksDrawer
          access={access}
          isOpen
          incident={incident}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer === "timeline"}>
        <TimelineEntryDrawer
          access={access}
          isOpen
          incident={incident}
          entries={incident.timeline}
          onClose={() => setDrawer(null)}
          onSaved={(_, message) => {
            setDrawer(null);
            syncAfterTimelineAppend(incident.id);
            toast.done(message);
          }}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer === "breach"}>
        <BreachAssessmentDrawer
          access={access}
          isOpen
          incident={incident}
          settings={settings}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer === "close"}>
        <CloseIncidentDrawer
          access={access}
          isOpen
          incident={incident}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onOpenBreachAssessment={() => setDrawer("breach")}
          onOpenExerciseRecord={() => setDrawer("exercise")}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={canManage && drawer === "exercise"}>
        <ExerciseRecordDrawer
          access={access}
          isOpen
          incident={incident}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      <OverlayPresence value={canManage ? reporting : null}>
        {({ law, report }) => (report ? (
          <AuthorityReportDrawer
            access={access}
            incident={incident}
            law={law}
            report={report}
            onClose={() => setReporting(null)}
            onSaved={handleSaved}
            onAccessChange={onAccessChange}
          />
        ) : (
          <ReportingDutyDrawer
            access={access}
            incident={incident}
            law={law}
            onClose={() => setReporting(null)}
            onSaved={(saved, message) => {
              handleSaved(saved, message);
              selectTab("reporting");
            }}
            onAccessChange={onAccessChange}
          />
        ))}
      </OverlayPresence>

      <OverlayPresence value={canManage && approvingExercise}>
        <ApproveExerciseDialog
          access={access}
          incident={incident}
          onStale={detail.retry}
          onClose={() => setApprovingExercise(false)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      </OverlayPresence>

      {canManage && (
        <SingleFactDialogs
          nextState={nextState}
          access={access}
          action={singleFact}
          incident={incident}
          settings={settings}
          onStale={syncAfterTimelineAppend}
          onClose={() => setSingleFact(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      )}

      <OverlayPresence value={canManage ? completingFollowUp : null}>
        {(followUp) => (
          <CompleteFollowUpDialog
            access={access}
            incidentId={incident.id}
            followUp={followUp}
            onClose={() => setCompletingFollowUp(null)}
            onCompleted={() => {
              setCompletingFollowUp(null);
              syncAfterFollowUpChange(incident.id);
              toast.done(t("followUpItemCompleted"));
            }}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(incident.reference)}
      title={incident.title}
      summary={summaryLine}
      isSummaryQuiet
      headingRef={headingRef}
      status={!canManage && <IncidentStateText state={incident.state} />}
      primaryAction={(
        <>
          {canManage && (
            <RecordStatusSelect
              label={t("incidentStatus")}
              value={INCIDENT_STATE_LABELS[incident.state]}
              transitions={[
                ...(incident.state === "closed" ? reopenStateOptions : stateOptions)
                  .filter(({ value }) => value !== incident.state)
                  .map(({ label, value }) => ({ label, commandLabel: t("setStatusTo", { status: label }), onClick: () => openSingleFact("state", value) })),
                ...(incident.state === "closed" ? [] : [{ label: closeLabel, onClick: () => openDrawer("close") }]),
              ]}
            />
          )}
          {primaryAction}
        </>
      )}
      secondaryActions={secondaryActions}
      notice={notice}
      tabs={tabs}
      facts={facts}
      plainFacts
      leadFacts={[t("owner"), t("severity")]}
      overlays={overlays}
    >
      {activeTab === "timeline" && (
        <TabPanel id="incident-panel-timeline" aria-label={t("timeline")}>
          <IncidentOutcome
            incident={incident}
            asOf={detail.data?.asOf ?? incident.updatedAt}
            canManage={canManage}
            onContain={() => openSingleFact("state", "contained")}
            onResolve={() => openSingleFact("state", "resolved")}
            onClose={() => openDrawer("close")}
            onSelectTab={selectTab}
          />
          <OutcomeBody>
            <IncidentOpenPoints
              incident={incident}
              canManage={canManage}
              hrefOf={(tab) => incidentDetailHref(incidentId, { tab, from: route.from })}
              onSelectTab={selectTab}
            />
            <OutcomeSection id={INCIDENT_TIMELINE_ID} title={t("timeline")}>
              <TimelineTab
                access={access}
                incident={incident}
                canManage={canManage}
                onAddEntry={() => openDrawer("timeline")}
                onAccessChange={onAccessChange}
              />
            </OutcomeSection>
          </OutcomeBody>
        </TabPanel>
      )}

      {activeTab === "exercise" && incident.isExercise && (
        <TabPanel id="incident-panel-exercise" aria-label={t("exerciseResults")}>
          <ExerciseTab
            incident={incident}
            memberId={access.memberId}
            canManage={canManage}
            redacted={recordRedacted}
            onEditRecord={() => openDrawer("exercise")}
            onApprove={() => { setLinkedPeek(null); setApprovingExercise(true); }}
            onEditLinks={() => openDrawer("links")}
          />
        </TabPanel>
      )}

      {activeTab === "breach" && hasBreach && (
        <TabPanel id="incident-panel-breach" aria-label={t("breachAssessment")}>
          <BreachAssessmentTab
            assessment={incident.breachAssessment}
            settings={settings}
            canManage={canManage && incident.state !== "closed"}
            onUpdate={() => openDrawer("breach")}
          />
        </TabPanel>
      )}

      {activeTab === "reporting" && (
        <TabPanel id="incident-panel-reporting" aria-label={t("reporting.tab")}>
          <ReportingTab
            incident={incident}
            canManage={canManage}
            onDecide={(law) => openReporting({ law })}
            onRecord={(law, report) => openReporting({ law, report })}
          />
        </TabPanel>
      )}

      {activeTab === "details" && (
        <TabPanel id="incident-panel-details" aria-label={t("details")}>
          <DetailsTab
            incident={incident}
            canManage={canManage}
            redacted={recordRedacted}
            unpinningId={unpinningId}
            onEditLinks={() => openDrawer("links")}
            onOpenLinkedPeek={setLinkedPeek}
            onUnpinEngagement={(engagementId) => unpinMutation.mutate(engagementId)}
            onCompleteFollowUp={openCompleteFollowUp}
          />
        </TabPanel>
      )}

      {activeTab === "activity" && (
        <TabPanel id="incident-panel-activity" aria-label={t("activity")}>
          <ActivityTab
            access={access}
            incidentId={incident.id}
            onAccessChange={onAccessChange}
          />
        </TabPanel>
      )}
    </Page>
  );
}
