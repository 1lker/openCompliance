import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { riskRecordHref } from "../risk-register/route";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { fieldStatus, useActionToast, type FieldProblem } from "../ui/feedback";
import {
  ContentStack,
  Facts,
  type FactItem,
  IndentedRow,
  InlineRow,
  ItemLines,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  RegisterTable,
  Rows,
  TabPanel,
  TightStack,
} from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { FormDialog } from "../ui/overlay/Dialogs";
import { Person } from "../ui/Person";
import { PageSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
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
  IncidentSeverityText,
  IncidentStateText,
  NotificationDecisionText,
  PROCESSING_ROLE_LABELS,
  TIMELINE_KIND_LABELS,
} from "./display";
import {
  BreachAssessmentDrawer,
  CloseIncidentDrawer,
  IncidentFormDrawer,
  IncidentLinksDrawer,
  SingleFactDialogs,
  TimelineEntryDrawer,
  type SingleFactAction,
} from "./forms";
import { IncidentLinkedPeek, type LinkedRecordTarget } from "./IncidentLinkedPeek";
import {
  focusFirstInvalid,
  isValidOptionalText,
  MAX_TEXT_CHARS,
  trimText,
  useIncidentWrite,
} from "./forms/formHelpers";
import {
  useIncidentActivityPage,
  useIncidentCacheSync,
  useIncidentDetail,
  useIncidentTimelinePage,
} from "./queries";
import {
  buildIncidentDetailSearch,
  incidentsBreadcrumbHref,
  parseIncidentDetailRoute,
  type IncidentTab,
} from "./route";
import { completeIncidentFollowUp, unpinIncidentFromEngagement } from "./transport";
import {
  isBreachKind,
  type BreachAssessment,
  type IncidentActivityEvent,
  type IncidentDetail,
  type IncidentFollowUp,
  type IncidentSettings,
  type IncidentTimelineEntry,
} from "./types";

type DetailDrawer = "edit" | "links" | "timeline" | "breach" | "close" | null;

function cleanChecklistLabel(label: string): string {
  return label.trim().replace(/\.+$/, "");
}

function CompleteFollowUpDialog({
  access,
  incidentId,
  followUp,
  onClose,
  onCompleted,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incidentId: string;
  followUp: IncidentFollowUp;
  onClose: () => void;
  onCompleted: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [note, setNote] = useState("");
  const [problem, setProblem] = useState<FieldProblem<"note"> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  function validateNote(): FieldProblem<"note"> | null {
    return isValidOptionalText(note, MAX_TEXT_CHARS)
      ? null
      : { field: "note", message: `Use up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` };
  }

  function submit() {
    if (write.busy) return;
    const next = validateNote();
    setProblem(next);
    if (next) {
      setFocusCount((count) => count + 1);
      return;
    }
    void write.run(
      (requestId, signal) => completeIncidentFollowUp(
        access,
        incidentId,
        followUp.id,
        requestId,
        trimText(note) || null,
        signal,
      ),
      () => onCompleted(),
      "The follow-up item could not be updated. Try again.",
    );
  }

  return (
    <FormDialog
      title="Complete follow-up item"
      subtitle={followUp.title}
      onClose={onClose}
      onSubmit={submit}
      submitLabel="Mark completed"
      isSubmitting={write.busy}
      error={write.error || undefined}
      formRef={formRef}
    >
      <TextArea
        label="Completion note"
        description="Summarize what was done to close this action."
        value={note}
        onChange={(value) => { setNote(value); setProblem(null); write.clearError(); }}
        onBlur={() => { if (note.trim()) setProblem(validateNote()); }}
        rows={3}
        maxLength={MAX_TEXT_CHARS}
        isOptional
        isDisabled={write.busy}
        status={fieldStatus(problem, "note")}
      />
    </FormDialog>
  );
}

function TimelineEntryRow({ entry }: { entry: IncidentTimelineEntry }) {
  const supportingKind = entry.csfFunction
    ? `${TIMELINE_KIND_LABELS[entry.entryKind]} (${CSF_FUNCTION_LABELS[entry.csfFunction]})`
    : TIMELINE_KIND_LABELS[entry.entryKind];
  return (
    <ListItem
      label={<Text weight="semibold">{entry.summary}</Text>}
      description={(
        <ItemLines>
          <InlineRow>
            <Person person={entry.author} inline />
            <Text type="supporting" color="secondary">
              · <DateText value={entry.occurredAt} withTime /> · {supportingKind}
            </Text>
          </InlineRow>
          {entry.redacted ? (
            <Text color="secondary">Redacted for audit review.</Text>
          ) : entry.body ? (
            <WrittenText as="p">{entry.body}</WrittenText>
          ) : null}
        </ItemLines>
      )}
    />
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
    <Region
      title="Timeline"
      meta={`${incident.timelineCount} ${incident.timelineCount === 1 ? "entry" : "entries"} · newest first`}
      description="Append-only response log. Entries cannot be edited or deleted; record corrections as new entries."
    >
      <ContentStack>
        {cursors.length > 0 && pagedQuery.isError && (
          <PageFailure
            kind="load"
            title="Could not load older timeline entries."
            onRetry={pagedQuery.retry}
          />
        )}
        {cursors.length > 0 && pagedQuery.isLoading ? (
          <RegionSkeleton label="Loading timeline entries" rows={2} />
        ) : entries.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No timeline entries yet"
            description="Record detection, containment, assessment, and recovery milestones as they occur."
            actions={canManage && incident.state !== "closed"
              ? <Button label="Add timeline entry" variant="secondary" onClick={onAddEntry} />
              : undefined}
          />
        ) : (
          <Rows aria-label="Incident timeline">
            {entries.map((entry) => <TimelineEntryRow key={entry.id} entry={entry} />)}
          </Rows>
        )}
        {(pageNumber > 1 || nextBefore !== null) && (
          <Pagination
            variant="none"
            label="Timeline pages"
            page={pageNumber}
            hasMore={nextBefore !== null}
            isDisabled={pagedQuery.isFetching}
            onChange={goToPage}
          />
        )}
      </ContentStack>
    </Region>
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
  const art33Items = settings?.art33Checklist.length ? settings.art33Checklist : DEFAULT_ART33_CHECKLIST;
  const art34Items = settings?.art34Checklist.length ? settings.art34Checklist : DEFAULT_ART34_CHECKLIST;

  if (!assessment) {
    return (
      <Region title="Breach assessment">
        <EmptyState
          isCompact
          headingLevel={3}
          title="No breach assessment recorded yet"
          description="Record awareness time, affected data, and notification decisions (GDPR Art. 33–34)."
          actions={canManage ? <Button label="Update assessment" variant="secondary" onClick={onUpdate} /> : undefined}
        />
      </Region>
    );
  }

  const redacted = assessment.restrictedFieldsRedacted;
  const art33Checked = new Set(assessment.art33Checklist);
  const art34Checked = new Set(assessment.art34Checklist);
  const showProcessorField = assessment.processingRole === "processor" || assessment.processingRole === "both";

  const subjectsSummary = redacted
    ? "Redacted for audit review."
    : [
      assessment.dataSubjectCategories.join(", "),
      assessment.approximateDataSubjects !== null ? `approx. ${assessment.approximateDataSubjects.toLocaleString("en-US")}` : null,
    ].filter(Boolean).join(" · ") || null;

  const recordsSummary = redacted
    ? "Redacted for audit review."
    : [
      assessment.personalDataCategories.join(", "),
      assessment.approximateRecords !== null ? `approx. ${assessment.approximateRecords.toLocaleString("en-US")}` : null,
    ].filter(Boolean).join(" · ") || null;

  const scopeFactItems: FactItem[] = [
    {
      label: "Awareness time",
      value: assessment.awareAt
        ? <DateText value={assessment.awareAt} withTime />
        : <Text color="secondary">Not set</Text>,
    },
    {
      label: "Processing role",
      value: <Text>{PROCESSING_ROLE_LABELS[assessment.processingRole]}</Text>,
    },
    ...(assessment.breachTypes.length > 0 ? [{
      label: "Affected security area",
      value: <Text>{assessment.breachTypes.map((item) => BREACH_CIA_LABELS[item]).join(", ")}</Text>,
    }] : []),
    ...(assessment.riskToIndividuals ? [{
      label: "Risk to people",
      value: <Text>{BREACH_RISK_LABELS[assessment.riskToIndividuals]}</Text>,
    }] : []),
    ...(showProcessorField ? [{
      label: "Controller informed",
      value: assessment.processorControllerInformedAt
        ? <DateText value={assessment.processorControllerInformedAt} withTime />
        : <Text color="secondary">Not notified yet</Text>,
    }] : []),
  ];

  const authoritySummaryItems: FactItem[] = [
    {
      label: "Decision",
      value: (
        <ItemLines>
          <NotificationDecisionText decision={assessment.authorityNotificationDecision} />
          {(assessment.authorityDecidedBy || assessment.authorityDecidedAt) && (
            <InlineRow>
              {assessment.authorityDecidedBy && <Person person={assessment.authorityDecidedBy} secondary="Decider" inline />}
              {assessment.authorityDecidedAt && (
                <Text type="supporting" color="secondary">
                  {assessment.authorityDecidedBy ? "· " : ""}
                  <DateText value={assessment.authorityDecidedAt} withTime />
                </Text>
              )}
            </InlineRow>
          )}
        </ItemLines>
      ),
    },
    ...(assessment.authorityNotifiedAt || assessment.authorityNotificationDecision === "notify" ? [{
      label: "Notified at",
      value: assessment.authorityNotifiedAt
        ? <DateText value={assessment.authorityNotifiedAt} withTime />
        : <Text color="secondary">Not notified yet</Text>,
    }] : []),
    ...(!redacted && assessment.authorityNotificationRef ? [{
      label: "Notification reference",
      value: <MachineText>{assessment.authorityNotificationRef}</MachineText>,
    }] : []),
    ...(!redacted && assessment.phasedUpdateRefs.length > 0 ? [{
      label: "Phased update references",
      value: <MachineText>{assessment.phasedUpdateRefs.join(", ")}</MachineText>,
    }] : []),
  ];

  const authorityProseItems: FactItem[] = [
    ...(!redacted && assessment.authorityDecisionReasoning ? [{
      label: "Reasoning",
      value: <WrittenText>{assessment.authorityDecisionReasoning}</WrittenText>,
    }] : []),
    ...((assessment.clockState === "notified_late" || (!redacted && assessment.delayReason)) ? [{
      label: "Reason for delay",
      value: redacted
        ? <Text color="secondary">Redacted for audit review.</Text>
        : assessment.delayReason
          ? <WrittenText>{assessment.delayReason}</WrittenText>
          : <StatusMark form="attention" label="Required" detail="when notified past 72 hours" />,
    }] : []),
  ];

  const dataSubjectSummaryItems: FactItem[] = [
    {
      label: "Decision",
      value: (
        <ItemLines>
          <NotificationDecisionText decision={assessment.dataSubjectsNotificationDecision} />
          {(assessment.dataSubjectsDecidedBy || assessment.dataSubjectsDecidedAt) && (
            <InlineRow>
              {assessment.dataSubjectsDecidedBy && <Person person={assessment.dataSubjectsDecidedBy} secondary="Decider" inline />}
              {assessment.dataSubjectsDecidedAt && (
                <Text type="supporting" color="secondary">
                  {assessment.dataSubjectsDecidedBy ? "· " : ""}
                  <DateText value={assessment.dataSubjectsDecidedAt} withTime />
                </Text>
              )}
            </InlineRow>
          )}
        </ItemLines>
      ),
    },
    ...(assessment.dataSubjectsNotifiedAt || assessment.dataSubjectsNotificationDecision === "notify" ? [{
      label: "Notified at",
      value: assessment.dataSubjectsNotifiedAt
        ? <DateText value={assessment.dataSubjectsNotifiedAt} withTime />
        : <Text color="secondary">Not notified yet</Text>,
    }] : []),
    ...(assessment.dataSubjectsExemptionBasis ? [{
      label: "Notification exemption",
      value: <Text>{ART34_EXEMPTION_LABELS[assessment.dataSubjectsExemptionBasis]}</Text>,
    }] : []),
  ];

  const dataSubjectProseItems: FactItem[] = !redacted && assessment.dataSubjectsDecisionReasoning
    ? [{ label: "Reasoning", value: <WrittenText>{assessment.dataSubjectsDecisionReasoning}</WrittenText> }]
    : [];

  const impactProseItems: FactItem[] = redacted
    ? []
    : [
      ...(assessment.likelyConsequences ? [{ label: "Likely consequences", value: <WrittenText>{assessment.likelyConsequences}</WrittenText> }] : []),
      ...(assessment.measuresTaken ? [{ label: "Measures taken", value: <WrittenText>{assessment.measuresTaken}</WrittenText> }] : []),
    ];

  const hasImpactDetails = !redacted && Boolean(
    subjectsSummary
    || recordsSummary
    || assessment.dpoContact
    || impactProseItems.length > 0,
  );

  const impactShortItems: FactItem[] = hasImpactDetails
    ? [
      {
        label: "Data subjects",
        value: subjectsSummary
          ? <Text>{subjectsSummary}</Text>
          : <Text color="secondary">Not set</Text>,
      },
      {
        label: "Personal data records",
        value: recordsSummary
          ? <Text>{recordsSummary}</Text>
          : <Text color="secondary">Not set</Text>,
      },
      ...(assessment.dpoContact ? [{ label: "DPO or contact point", value: <Text>{assessment.dpoContact}</Text> }] : []),
    ]
    : [];

  return (
    <>
      <Region
        title="Notification clock and scope"
        actions={canManage ? <Button label="Update assessment" variant="secondary" onClick={onUpdate} /> : undefined}
      >
        <Facts placement="page" items={scopeFactItems} />
      </Region>

      <Region title="Supervisory authority notification" description="GDPR Art. 33(1) and 33(5)">
        <ContentStack>
          <Facts placement="page" items={authoritySummaryItems} />
          {authorityProseItems.length > 0 && <Facts placement="stack" items={authorityProseItems} />}
          {redacted && <Text color="secondary">Restricted reasoning and notification references are redacted for audit review.</Text>}
        </ContentStack>
      </Region>

      <Region title="Data subject notification" description="GDPR Art. 34">
        <ContentStack>
          <Facts placement="page" items={dataSubjectSummaryItems} />
          {dataSubjectProseItems.length > 0 && <Facts placement="stack" items={dataSubjectProseItems} />}
          {redacted && <Text color="secondary">Restricted decision reasoning is redacted for audit review.</Text>}
        </ContentStack>
      </Region>

      <Region title="Affected people, data, and impact">
        {redacted ? (
          <Text color="secondary">Redacted for audit review.</Text>
        ) : !hasImpactDetails ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No impact details recorded"
            description={canManage
              ? "Record affected people, data categories, consequences, and measures."
              : "No affected people, data categories, consequences, or measures recorded."}
            actions={canManage ? <Button label="Add details" variant="secondary" onClick={onUpdate} /> : undefined}
          />
        ) : (
          <ContentStack>
            {impactShortItems.length > 0 && <Facts placement="page" items={impactShortItems} />}
            {impactProseItems.length > 0 && <Facts placement="stack" items={impactProseItems} />}
          </ContentStack>
        )}
      </Region>

      <Region
        title="Authority notification checklist"
        description="GDPR Art. 33"
        meta={`${art33Checked.size} of ${art33Items.length} complete`}
        actions={canManage ? <Button label="Update checklist" variant="secondary" onClick={onUpdate} /> : undefined}
      >
        <Rows aria-label="GDPR Article 33 checklist">
          {art33Items.map((item) => {
            const label = cleanChecklistLabel(item.label);
            const citation = item.citation || undefined;
            return (
              <ListItem
                key={item.id}
                label={art33Checked.has(item.id)
                  ? <StatusMark form="done" appearance="plain" label={label} detail={citation} />
                  : <StatusMark form="plain" appearance="plain" icon="oc:notRun" label={label} detail={citation} />}
              />
            );
          })}
        </Rows>
      </Region>

      <Region title="Data subject notice checklist" description="GDPR Art. 34" meta={`${art34Checked.size} of ${art34Items.length} complete`}>
        <Rows aria-label="GDPR Article 34 checklist">
          {art34Items.map((item) => {
            const label = cleanChecklistLabel(item.label);
            const citation = item.citation || undefined;
            return (
              <ListItem
                key={item.id}
                label={art34Checked.has(item.id)
                  ? <StatusMark form="done" appearance="plain" label={label} detail={citation} />
                  : <StatusMark form="plain" appearance="plain" icon="oc:notRun" label={label} detail={citation} />}
              />
            );
          })}
        </Rows>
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
  function linkClickHandler(target: LinkedRecordTarget) {
    return (event: MouseEvent) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
      event.preventDefault();
      onOpenLinkedPeek(target);
    };
  }

  const recordLinkItems: FactItem[] = [
    ...(incident.affectedSystems.length > 0 ? [{
      label: "Affected systems",
      value: (
        <ItemLines>
          {incident.affectedSystems.map((system) => (
            <InlineRow key={system.id}>
              {canManage ? (
                <Link
                  href={workspaceHref("program-scope", { entry: system.id })}
                  hasUnderline
                  onClick={linkClickHandler({ kind: "scope", id: system.id, title: system.name })}
                >
                  {system.name}
                </Link>
              ) : (
                <Text>{system.name}</Text>
              )}
              {system.kind && <Text type="supporting" color="secondary">· {system.kind}</Text>}
            </InlineRow>
          ))}
        </ItemLines>
      ),
    }] : []),
    ...(incident.linkedControls.length > 0 ? [{
      label: "Linked controls",
      value: (
        <ItemLines>
          {incident.linkedControls.map((control) => (
            canManage ? (
              <Link
                key={control.id}
                href={workspaceHref("controls", { control: control.id })}
                hasUnderline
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
      label: "Linked risks",
      value: (
        <ItemLines>
          {incident.linkedRisks.map((risk) => (
            canManage ? (
              <Link
                key={risk.id}
                href={riskRecordHref(risk.id)}
                hasUnderline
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
      label: "Linked evidence",
      value: (
        <ItemLines>
          {incident.linkedDocuments.map((doc) => (
            canManage ? (
              <Link
                key={doc.id}
                href={workspaceHref("evidence", { section: "documents", document: doc.id })}
                hasUnderline
                onClick={linkClickHandler({ kind: "document", id: doc.id, title: doc.title })}
              >
                {doc.title}
              </Link>
            ) : (
              <Text key={doc.id}>{doc.title}</Text>
            )
          ))}
        </ItemLines>
      ),
    }] : []),
  ];

  const hasAnyLinks = recordLinkItems.length > 0 || incident.engagements.length > 0;
  const canEditLinks = canManage && incident.state !== "closed";

  const closingMetadataItems: FactItem[] = [
    { label: "Reporter", value: <Person person={incident.reporter} emptyLabel="Not set" /> },
    { label: "Reported", value: <DateText value={incident.reportedAt} withTime /> },
    ...(incident.containedAt ? [{ label: "Contained", value: <DateText value={incident.containedAt} withTime /> }] : []),
    ...(incident.resolvedAt ? [{ label: "Resolved", value: <DateText value={incident.resolvedAt} withTime /> }] : []),
    ...(incident.closedAt ? [{ label: "Closed", value: <DateText value={incident.closedAt} withTime /> }] : []),
  ];

  const hasClosingReview = incident.state === "closed" || Boolean(incident.correctiveActions);
  const closingProseItems: FactItem[] = [
    ...(redacted && hasClosingReview
      ? [{ label: "Root cause", value: <Text color="secondary">Redacted for audit review.</Text> }]
      : incident.rootCause
        ? [{ label: "Root cause", value: <WrittenText>{incident.rootCause}</WrittenText> }]
        : []),
    ...(incident.correctiveActions
      ? [{ label: "Corrective actions", value: <WrittenText>{incident.correctiveActions}</WrittenText> }]
      : []),
    ...(redacted && hasClosingReview
      ? [{ label: "Lessons learned", value: <Text color="secondary">Redacted for audit review.</Text> }]
      : incident.lessonsLearned
        ? [{ label: "Lessons learned", value: <WrittenText>{incident.lessonsLearned}</WrittenText> }]
        : []),
  ];

  return (
    <>
      <Region
        title="Affected systems and links"
        actions={hasAnyLinks && canEditLinks
          ? <Button label="Edit links" variant="secondary" onClick={onEditLinks} />
          : undefined}
      >
        {!hasAnyLinks ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No linked records yet"
            description={canEditLinks
              ? "Link affected systems, controls, risks, or evidence documents."
              : "No affected systems, controls, risks, or evidence documents linked."}
            actions={canEditLinks
              ? <Button label="Link records" variant="secondary" onClick={onEditLinks} />
              : undefined}
          />
        ) : (
          <ContentStack>
            {recordLinkItems.length > 0 && <Facts placement="page" items={recordLinkItems} />}
            {incident.engagements.length > 0 && (
              <Facts
                placement="stack"
                items={[
                  {
                    label: "Audit engagements",
                    value: (
                      <TightStack>
                        {incident.engagements.map((pin) => (
                          <InlineRow key={pin.engagementId} justify="between">
                            <ItemLines>
                              <Link href={workspaceHref("engagements", { engagement: pin.engagementId })} hasUnderline>
                                {pin.title}
                              </Link>
                              <Text type="supporting" color="secondary">
                                {pin.redactRestrictedFields ? "Restricted fields redacted" : "Full record shared"} · Pinned <DateText value={pin.pinnedAt} withTime />
                              </Text>
                            </ItemLines>
                            {canManage && (
                              <MoreMenu
                                label={`More actions for ${pin.title}`}
                                alignment="end"
                                isDisabled={unpinningId === pin.engagementId}
                                items={[
                                  {
                                    id: "unpin",
                                    label: "Remove from engagement",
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
        )}
      </Region>

      <Region title="Closing review and learning">
        <ContentStack>
          {closingProseItems.length > 0 && <Facts placement="stack" items={closingProseItems} />}
          <Facts placement="page" items={closingMetadataItems} />
        </ContentStack>
      </Region>

      {/* DESIGN-GATE check 6: each nested follow-up item gets its own indented row with state, Person with relationship label, DueText, and row MoreMenu. */}
      <Region
        title="Follow-up items"
        meta={`${incident.followUpItems.length} ${incident.followUpItems.length === 1 ? "item" : "items"}`}
      >
        {incident.followUpItems.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No follow-up items"
            description="Follow-up actions recorded when closing the incident appear here with their owners and due dates."
          />
        ) : (
          <Rows aria-label="Follow-up items">
            {incident.followUpItems.map((item) => (
              <ListItem
                key={item.id}
                label={<Text>{item.title}</Text>}
                description={(
                  <ItemLines>
                    <IndentedRow>
                      <InlineRow justify="between">
                        <InlineRow>
                          <LifecycleText
                            kind="remediation"
                            state={item.status === "completed" ? "closed" : "open"}
                          />
                          <Person
                            person={item.owner}
                            secondary="Owner"
                            operator={item.ownerActive ? undefined : false}
                            inline
                          />
                          {item.status === "open" ? (
                            <DueText
                              date={item.dueOn}
                              state={item.overdue ? "overdue" : "none"}
                              prefix="Due"
                            />
                          ) : item.completedAt ? (
                            <Text type="supporting" color="secondary">
                              Completed <DateText value={item.completedAt} />
                            </Text>
                          ) : null}
                        </InlineRow>
                        {canManage && item.status === "open" && (
                          <MoreMenu
                            label={`More actions for ${item.title}`}
                            alignment="end"
                            items={[
                              {
                                id: "complete",
                                label: "Mark completed",
                                onClick: () => onCompleteFollowUp(item),
                              },
                            ]}
                          />
                        )}
                      </InlineRow>
                    </IndentedRow>
                    {item.completionNote && (
                      <IndentedRow>
                        <Text type="supporting" color="secondary">{item.completionNote}</Text>
                      </IndentedRow>
                    )}
                  </ItemLines>
                )}
              />
            ))}
          </Rows>
        )}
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
  const [cursors, setCursors] = useState<string[]>([]);
  const activeCursor = cursors.at(-1) ?? null;
  const query = useIncidentActivityPage(access, incidentId, activeCursor, true, onAccessChange);
  const page = query.data;
  const events = page?.events ?? [];
  const pageNumber = cursors.length + 1;

  const narrowColumns: TableColumn<IncidentActivityEvent>[] = [{
    key: "event",
    header: "Event",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (event) => (
      <ItemLines>
        <Text>
          {activityKindLabel(event.kind)}
          {event.auditEngagementTitle ? ` · ${event.auditEngagementTitle}` : ""}
        </Text>
        <InlineRow>
          <Person person={event.member} inline />
          <Text type="supporting" color="secondary">· <DateText value={event.recordedAt} withTime /></Text>
        </InlineRow>
      </ItemLines>
    ),
  }];

  const desktopColumns: TableColumn<IncidentActivityEvent>[] = [
    {
      key: "time",
      header: "Time",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (event) => <DateText value={event.recordedAt} withTime />,
    },
    {
      key: "actor",
      header: "Actor",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (event) => <Person person={event.member} />,
    },
    {
      key: "action",
      header: "Action",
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
    <Region title="Activity" meta="Newest first">
      <ContentStack>
        {query.isError && (
          page ? (
            <PageFailure
              kind="refresh"
              announcement="alert"
              title="Activity could not be refreshed."
              description={query.loadedAt ? undefined : "Showing the last loaded events."}
              loadedAt={query.loadedAt || undefined}
              onRetry={query.retry}
            />
          ) : (
            <PageFailure
              kind="load"
              title="Activity could not be loaded."
              onRetry={query.retry}
            />
          )
        )}
        {!page && query.isLoading ? (
          <RegionSkeleton label="Loading activity" rows={2} />
        ) : events.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No activity recorded yet"
            description="Changes and audit reads for this incident appear here."
          />
        ) : (
          <RegisterTable
            kind="log"
            aria-label="Incident activity"
            aria-busy={query.isFetching}
            data={events}
            idKey="id"
            columns={desktopColumns}
            narrowColumns={narrowColumns}
            verticalAlign="middle"
            pagination={(pageNumber > 1 || page?.nextBefore !== null) ? (
              <Pagination
                variant="none"
                label="Activity pages"
                page={pageNumber}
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
    </Region>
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
  const route = useMemo(() => parseIncidentDetailRoute(search), [search]);
  const host = usePageHostContext();
  const toast = useActionToast();
  const canManage = meets(access, MANAGE_INCIDENTS_REQUIRES);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const { syncSavedIncident, syncAfterTimelineAppend, syncAfterFollowUpChange } = useIncidentCacheSync(access);

  const detail = useIncidentDetail(access, incidentId, onAccessChange);
  const incident = detail.data?.incident ?? null;
  const settings = detail.data?.settings;

  const [drawer, setDrawer] = useState<DetailDrawer>(null);
  const [linkedPeek, setLinkedPeek] = useState<LinkedRecordTarget | null>(null);
  const [singleFact, setSingleFact] = useState<SingleFactAction | null>(null);
  const [completingFollowUp, setCompletingFollowUp] = useState<IncidentFollowUp | null>(null);
  const [unpinningId, setUnpinningId] = useState<string | null>(null);

  function openDrawer(next: DetailDrawer) {
    if (next !== null) setLinkedPeek(null);
    setDrawer(next);
  }

  function openSingleFact(next: SingleFactAction) {
    setLinkedPeek(null);
    setSingleFact(next);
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
      toast.done("Removed from engagement.");
    },
    onError: (failure) => {
      setUnpinningId(null);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) return;
      toast.failed("Could not remove incident from engagement.");
    },
  });

  const backHref = incidentsBreadcrumbHref(route.from);
  const crumbs = (current: string) => (
    <Breadcrumbs label="Incident navigation">
      <BreadcrumbItem href={backHref}>Incidents</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{current}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.unavailable) {
    return (
      <Page type="record" title="Incident" breadcrumbs={crumbs("Unavailable")}>
        <EmptyState
          headingLevel={2}
          title="Incident unavailable"
          description="Your workspace access changed while reading this incident."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (detail.notFound) {
    return (
      <Page type="record" title="Incident" breadcrumbs={crumbs("Not found")}>
        <EmptyState
          headingLevel={2}
          title="Incident not found"
          description="It may not exist, or it may not be shared with you."
          actions={<Link href={backHref} hasUnderline>Back to incidents</Link>}
        />
      </Page>
    );
  }

  if (!incident) {
    if (detail.isError) {
      return (
        <Page type="record" title="Incident" breadcrumbs={crumbs("Load error")}>
          <PageFailure
            kind="load"
            title="Could not load incident."
            onRetry={detail.retry}
          />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs
            areaBreadcrumbs={host?.areaBreadcrumbs}
            screenBreadcrumbs={crumbs("Loading")}
          />
          <PageSkeleton kind="record" label="Loading incident" />
        </ContentStack>
      </Page>
    );
  }

  const hasBreach = isBreachKind(incident.kind);
  const activeTab: IncidentTab = route.tab === "breach" && !hasBreach ? "timeline" : route.tab;

  function selectTab(next: IncidentTab) {
    onNavigateSearch(buildIncidentDetailSearch(incidentId, next, route.from), { replace: true });
  }

  function handleSaved(saved: IncidentDetail, message: string) {
    setDrawer(null);
    setSingleFact(null);
    syncSavedIncident(saved);
    toast.done(message);
  }

  const primaryAction = canManage && incident.state !== "closed"
    ? incident.state === "resolved"
      ? <Button label="Close incident" variant="primary" onClick={() => openDrawer("close")} />
      : <Button label="Add timeline entry" variant="primary" onClick={() => openDrawer("timeline")} />
    : undefined;

  const menuItems: MoreMenuProps["items"] = canManage
    ? [
      ...(incident.state !== "closed"
        ? [
          { id: "edit", label: incident.isExercise ? "Edit exercise" : "Edit incident", onClick: () => openDrawer("edit") },
          { id: "state", label: "Change status", onClick: () => openSingleFact("state") },
          { id: "owner", label: "Change owner", onClick: () => openSingleFact("owner") },
          { id: "severity", label: "Change severity", onClick: () => openSingleFact("severity") },
          {
            id: "breach",
            label: hasBreach ? "Update breach assessment" : "Flag as personal data breach",
            onClick: () => openDrawer("breach"),
          },
        ]
        : []),
      { id: "engagement", label: "Pin to engagement", onClick: () => openSingleFact("engagement") },
    ]
    : [];

  const secondaryActions = canManage ? (
    <>
      {incident.state === "closed" ? (
        <Button label="Reopen incident" variant="secondary" onClick={() => openSingleFact("state")} />
      ) : incident.state === "resolved" ? (
        <Button label="Add timeline entry" variant="secondary" onClick={() => openDrawer("timeline")} />
      ) : (
        <Button label="Close incident" variant="secondary" onClick={() => openDrawer("close")} />
      )}
      {menuItems.length > 0 && (
        <PageHeaderMenu label={`More actions for ${incident.title}`} items={menuItems} />
      )}
    </>
  ) : undefined;

  const summaryLine = incident.description
    || [incident.reference, INCIDENT_KIND_LABELS[incident.kind], incident.isExercise ? "Exercise" : null]
      .filter(Boolean)
      .join(" · ");

  const recordRedacted = incident.breachAssessment?.restrictedFieldsRedacted === true
    || incident.breach?.restrictedFieldsRedacted === true
    || (!canManage && incident.engagements.some((pin) => pin.redactRestrictedFields));

  const notice = detail.isError ? (
    <PageFailure
      kind="refresh"
      announcement="alert"
      title="Incident could not be refreshed."
      description={detail.loadedAt ? undefined : "Showing the last loaded record."}
      loadedAt={detail.loadedAt || undefined}
      onRetry={detail.retry}
    />
  ) : recordRedacted ? (
    <ItemLines>
      <InlineRow>
        <Icon icon="info" size="sm" color="secondary" />
        <Text weight="semibold">Restricted fields redacted for audit review</Text>
      </InlineRow>
      <Text color="secondary">
        Sensitive personal data breach details and internal root-cause notes are hidden by the engagement's redaction setting.
      </Text>
    </ItemLines>
  ) : undefined;

  const tabs = (
    <TabList
      role="tablist"
      value={activeTab}
      onChange={(value) => selectTab(value as IncidentTab)}
      aria-label="Incident sections"
    >
      <Tab
        value="timeline"
        label="Timeline"
        panelId="incident-panel-timeline"
        endContent={<Text type="supporting">{incident.timelineCount}</Text>}
      />
      {hasBreach && <Tab value="breach" label="Breach assessment" panelId="incident-panel-breach" />}
      <Tab value="details" label="Details" panelId="incident-panel-details" />
      <Tab value="activity" label="Activity" panelId="incident-panel-activity" />
    </TabList>
  );

  const facts = (
    <Facts
      placement="page"
      items={[
        { label: "Status", value: <IncidentStateText state={incident.state} /> },
        {
          label: "Owner",
          value: <Person person={incident.owner} operator={incident.ownerActive ? undefined : false} />,
        },
        { label: "Severity", value: <IncidentSeverityText severity={incident.severity} settings={settings} /> },
        { label: "Detected", value: <DateText value={incident.detectedAt} withTime /> },
        hasBreach
          ? {
            label: "72-hour deadline",
            value: <BreachClockText breach={incident.breachAssessment ?? incident.breach} />,
          }
          : {
            label: "Affected systems",
            value: incident.affectedSystems.length === 0
              ? <Text color="secondary">Not set</Text>
              : <Text>{incident.affectedSystems.length === 1 ? "1 system" : `${incident.affectedSystems.length} systems`}</Text>,
          },
      ]}
    />
  );

  const overlays = (
    <>
      {canManage && (
        <IncidentLinkedPeek
          access={access}
          target={drawer === null && singleFact === null && completingFollowUp === null ? linkedPeek : null}
          onClose={() => setLinkedPeek(null)}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && drawer === "edit" && (
        <IncidentFormDrawer
          access={access}
          isOpen
          incident={incident}
          settings={settings}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && drawer === "links" && (
        <IncidentLinksDrawer
          access={access}
          isOpen
          incident={incident}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && drawer === "timeline" && (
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
      )}

      {canManage && drawer === "breach" && (
        <BreachAssessmentDrawer
          access={access}
          isOpen
          incident={incident}
          settings={settings}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && drawer === "close" && (
        <CloseIncidentDrawer
          access={access}
          isOpen
          incident={incident}
          onClose={() => setDrawer(null)}
          onSaved={handleSaved}
          onOpenBreachAssessment={() => setDrawer("breach")}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && (
        <SingleFactDialogs
          access={access}
          action={singleFact}
          incident={incident}
          settings={settings}
          onClose={() => setSingleFact(null)}
          onSaved={handleSaved}
          onAccessChange={onAccessChange}
        />
      )}

      {canManage && completingFollowUp && (
        <CompleteFollowUpDialog
          access={access}
          incidentId={incident.id}
          followUp={completingFollowUp}
          onClose={() => setCompletingFollowUp(null)}
          onCompleted={() => {
            setCompletingFollowUp(null);
            syncAfterFollowUpChange(incident.id);
            toast.done("Follow-up item completed.");
          }}
          onAccessChange={onAccessChange}
        />
      )}
    </>
  );

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(incident.reference)}
      title={incident.title}
      description={summaryLine}
      headingRef={headingRef}
      primaryAction={primaryAction}
      secondaryActions={secondaryActions}
      notice={notice}
      tabs={tabs}
      facts={facts}
      overlays={overlays}
    >
      {activeTab === "timeline" && (
        <TabPanel id="incident-panel-timeline" aria-label="Timeline">
          <TimelineTab
            access={access}
            incident={incident}
            canManage={canManage}
            onAddEntry={() => openDrawer("timeline")}
            onAccessChange={onAccessChange}
          />
        </TabPanel>
      )}

      {activeTab === "breach" && hasBreach && (
        <TabPanel id="incident-panel-breach" aria-label="Breach assessment">
          <BreachAssessmentTab
            assessment={incident.breachAssessment}
            settings={settings}
            canManage={canManage && incident.state !== "closed"}
            onUpdate={() => openDrawer("breach")}
          />
        </TabPanel>
      )}

      {activeTab === "details" && (
        <TabPanel id="incident-panel-details" aria-label="Details">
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
        <TabPanel id="incident-panel-activity" aria-label="Activity">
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
