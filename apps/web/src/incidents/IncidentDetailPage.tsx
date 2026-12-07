import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { fieldStatus, useActionToast, type FieldProblem } from "../ui/feedback";
import { PageHeader, PageHeaderMenu } from "../ui/PageHeader";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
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
  SingleFactDialogs,
  TimelineEntryDrawer,
  type SingleFactAction,
} from "./forms";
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

type DetailDrawer = "edit" | "timeline" | "breach" | "close" | null;

function DetailFrame({ children }: { children: ReactNode }) {
  return (
    <Layout
      height="auto"
      contentWidth={960}
      padding={0}
      content={(
        <LayoutContent padding={0} isScrollable={false}>
          <VStack width="100%" hAlign="center">
            <VStack width="100%" maxWidth={960}>
              {children}
            </VStack>
          </VStack>
        </LayoutContent>
      )}
    />
  );
}

function DetailSkeleton() {
  return (
    <VStack gap={4} aria-busy="true" aria-label="Loading incident">
      <Skeleton width="45%" height="var(--spacing-8)" />
      <Skeleton width="100%" height="var(--spacing-12)" />
      <Skeleton width="100%" height="var(--spacing-12)" />
    </VStack>
  );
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

  function close() {
    if (!write.busy) onClose();
  }

  function validateNote(): FieldProblem<"note"> | null {
    return isValidOptionalText(note, MAX_TEXT_CHARS)
      ? null
      : { field: "note", message: `Use up to ${MAX_TEXT_CHARS.toLocaleString("en")} characters.` };
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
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
    <Dialog isOpen onOpenChange={(open) => { if (!open) close(); }} purpose="form">
      <form ref={formRef} noValidate onSubmit={submit} onChange={write.clearError}>
        <Layout
          header={(
            <DialogHeader
              title="Complete follow-up item"
              subtitle={followUp.title}
              onOpenChange={(open) => { if (!open) close(); }}
            />
          )}
          content={(
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {write.error && <Banner status="error" role="alert" title={write.error} />}
                <TextArea
                  label="Completion note"
                  description="Summarise what was done to close this action."
                  value={note}
                  onChange={(value) => { setNote(value); setProblem(null); }}
                  onBlur={() => { if (note.trim()) setProblem(validateNote()); }}
                  rows={3}
                  maxLength={MAX_TEXT_CHARS}
                  isOptional
                  isDisabled={write.busy}
                  status={fieldStatus(problem, "note")}
                />
              </FormLayout>
            </LayoutContent>
          )}
          footer={(
            <LayoutFooter hasDivider>
              <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
                <Button type="button" label="Cancel" variant="ghost" isDisabled={write.busy} onClick={close} />
                <Button
                  type="submit"
                  label="Mark completed"
                  variant="primary"
                  isLoading={write.busy}
                  isDisabled={write.busy}
                />
              </HStack>
            </LayoutFooter>
          )}
        />
      </form>
    </Dialog>
  );
}

function TimelineEntryRow({ entry }: { entry: IncidentTimelineEntry }) {
  const supportingKind = entry.csfFunction
    ? `${TIMELINE_KIND_LABELS[entry.entryKind]} (${CSF_FUNCTION_LABELS[entry.csfFunction]})`
    : TIMELINE_KIND_LABELS[entry.entryKind];
  return (
    <ListItem
      label={<Heading level={3}>{entry.summary}</Heading>}
      description={(
        <VStack gap={1}>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <Person person={entry.author} inline />
            <Text type="supporting" color="secondary">
              · <DateText value={entry.occurredAt} withTime /> · {supportingKind}
            </Text>
          </HStack>
          {entry.redacted ? (
            <Text color="secondary">Redacted for audit review.</Text>
          ) : entry.body ? (
            <WrittenText as="p">{entry.body}</WrittenText>
          ) : null}
        </VStack>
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
      <VStack gap={3}>
        {cursors.length > 0 && pagedQuery.isError && (
          <Banner
            status="error"
            role="alert"
            title="Could not load older timeline entries."
            endContent={<Button label="Retry" variant="secondary" onClick={pagedQuery.retry} />}
          />
        )}
        {cursors.length > 0 && pagedQuery.isLoading ? (
          <VStack gap={2} aria-busy="true" aria-label="Loading timeline entries">
            <Skeleton width="100%" height="var(--spacing-10)" />
            <Skeleton width="100%" height="var(--spacing-10)" />
          </VStack>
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
          <List aria-label="Incident timeline" hasDividers edge="flush">
            {entries.map((entry) => <TimelineEntryRow key={entry.id} entry={entry} />)}
          </List>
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
      </VStack>
    </Region>
  );
}

function BreachAssessmentTab({
  assessment,
  settings,
  canManage,
  narrow,
  onUpdate,
}: {
  assessment: BreachAssessment | null;
  settings?: IncidentSettings;
  canManage: boolean;
  narrow: boolean;
  onUpdate: () => void;
}) {
  const art33Items = settings?.art33Checklist.length ? settings.art33Checklist : DEFAULT_ART33_CHECKLIST;
  const art34Items = settings?.art34Checklist.length ? settings.art34Checklist : DEFAULT_ART34_CHECKLIST;

  if (!assessment) {
    return (
      <Region
        title="Breach assessment"
        actions={canManage ? <Button label="Update assessment" variant="secondary" onClick={onUpdate} /> : undefined}
      >
        <EmptyState
          isCompact
          headingLevel={3}
          title="No breach assessment recorded yet"
          description="Record awareness time, affected data categories, and notification decisions for GDPR Articles 33 and 34."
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
    ].filter(Boolean).join(" · ") || "Not recorded";

  const recordsSummary = redacted
    ? "Redacted for audit review."
    : [
      assessment.personalDataCategories.join(", "),
      assessment.approximateRecords !== null ? `approx. ${assessment.approximateRecords.toLocaleString("en-US")}` : null,
    ].filter(Boolean).join(" · ") || "Not recorded";

  return (
    <VStack gap={6}>
      <Region
        title="Notification clock and scope"
        actions={canManage ? <Button label="Update assessment" variant="secondary" onClick={onUpdate} /> : undefined}
      >
        <MetadataList
          columns={narrow ? "single" : (showProcessorField ? 5 : 4)}
          orientation="vertical"
          label={{ position: "top" }}
        >
          <MetadataListItem label="Awareness time">
            {assessment.awareAt
              ? <DateText value={assessment.awareAt} withTime />
              : <Text color="secondary">Not recorded</Text>}
          </MetadataListItem>
          <MetadataListItem label="Processing role">
            <Text>{PROCESSING_ROLE_LABELS[assessment.processingRole]}</Text>
          </MetadataListItem>
          <MetadataListItem label="Breach type">
            {assessment.breachTypes.length > 0
              ? <Text>{assessment.breachTypes.map((item) => BREACH_CIA_LABELS[item]).join(", ")}</Text>
              : <Text color="secondary">Not specified</Text>}
          </MetadataListItem>
          <MetadataListItem label="Risk to individuals">
            {assessment.riskToIndividuals
              ? <Text>{BREACH_RISK_LABELS[assessment.riskToIndividuals]}</Text>
              : <Text color="secondary">Not assessed</Text>}
          </MetadataListItem>
          {showProcessorField && (
            <MetadataListItem label="Controller informed">
              {assessment.processorControllerInformedAt
                ? <DateText value={assessment.processorControllerInformedAt} withTime />
                : <Text color="secondary">Not recorded</Text>}
            </MetadataListItem>
          )}
        </MetadataList>
      </Region>

      <Divider />

      <Region title="Supervisory authority notification" description="GDPR Article 33(1) and Article 33(5) decision record.">
        <MetadataList orientation="vertical" label={narrow ? { position: "top" } : undefined}>
          <MetadataListItem label="Decision">
            <VStack gap={1}>
              <NotificationDecisionText decision={assessment.authorityNotificationDecision} />
              {(assessment.authorityDecidedBy || assessment.authorityDecidedAt) && (
                <HStack gap={2} wrap="wrap" vAlign="center">
                  {assessment.authorityDecidedBy && <Person person={assessment.authorityDecidedBy} secondary="Decider" inline />}
                  {assessment.authorityDecidedAt && (
                    <Text type="supporting" color="secondary">
                      {assessment.authorityDecidedBy ? "· " : ""}
                      <DateText value={assessment.authorityDecidedAt} withTime />
                    </Text>
                  )}
                </HStack>
              )}
            </VStack>
          </MetadataListItem>
          <MetadataListItem label="Reasoning">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : assessment.authorityDecisionReasoning
                ? <WrittenText>{assessment.authorityDecisionReasoning}</WrittenText>
                : <Text color="secondary">Not recorded</Text>}
          </MetadataListItem>
          <MetadataListItem label="Notified at">
            {assessment.authorityNotifiedAt
              ? <DateText value={assessment.authorityNotifiedAt} withTime />
              : <Text color="secondary">Not notified</Text>}
          </MetadataListItem>
          <MetadataListItem label="Notification reference">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : assessment.authorityNotificationRef
                ? <Text className="oc-machine-text">{assessment.authorityNotificationRef}</Text>
                : <Text color="secondary">None recorded</Text>}
          </MetadataListItem>
          <MetadataListItem label="Phased update references">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : assessment.phasedUpdateRefs.length > 0
                ? <Text className="oc-machine-text">{assessment.phasedUpdateRefs.join(", ")}</Text>
                : <Text color="secondary">None recorded</Text>}
          </MetadataListItem>
          {(assessment.clockState === "notified_late" || assessment.delayReason) && (
            <MetadataListItem label="Reason for delay">
              {redacted
                ? <Text color="secondary">Redacted for audit review.</Text>
                : assessment.delayReason
                  ? <WrittenText>{assessment.delayReason}</WrittenText>
                  : <StatusMark form="attention" label="Required when notified past 72 hours" />}
            </MetadataListItem>
          )}
        </MetadataList>
      </Region>

      <Divider />

      <Region title="Data subject communication" description="GDPR Article 34 decision record.">
        <MetadataList orientation="vertical" label={narrow ? { position: "top" } : undefined}>
          <MetadataListItem label="Decision">
            <VStack gap={1}>
              <NotificationDecisionText decision={assessment.dataSubjectsNotificationDecision} />
              {(assessment.dataSubjectsDecidedBy || assessment.dataSubjectsDecidedAt) && (
                <HStack gap={2} wrap="wrap" vAlign="center">
                  {assessment.dataSubjectsDecidedBy && <Person person={assessment.dataSubjectsDecidedBy} secondary="Decider" inline />}
                  {assessment.dataSubjectsDecidedAt && (
                    <Text type="supporting" color="secondary">
                      {assessment.dataSubjectsDecidedBy ? "· " : ""}
                      <DateText value={assessment.dataSubjectsDecidedAt} withTime />
                    </Text>
                  )}
                </HStack>
              )}
            </VStack>
          </MetadataListItem>
          <MetadataListItem label="Reasoning">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : assessment.dataSubjectsDecisionReasoning
                ? <WrittenText>{assessment.dataSubjectsDecisionReasoning}</WrittenText>
                : <Text color="secondary">Not recorded</Text>}
          </MetadataListItem>
          <MetadataListItem label="Notified at">
            {assessment.dataSubjectsNotifiedAt
              ? <DateText value={assessment.dataSubjectsNotifiedAt} withTime />
              : <Text color="secondary">Not notified</Text>}
          </MetadataListItem>
          {assessment.dataSubjectsExemptionBasis && (
            <MetadataListItem label="Art. 34(3) exemption">
              <Text>{ART34_EXEMPTION_LABELS[assessment.dataSubjectsExemptionBasis]}</Text>
            </MetadataListItem>
          )}
        </MetadataList>
      </Region>

      <Divider />

      <Region title="Affected people, data and impact">
        <MetadataList orientation="vertical" label={narrow ? { position: "top" } : undefined}>
          <MetadataListItem label="Data subjects">
            <Text color={redacted ? "secondary" : "primary"}>{subjectsSummary}</Text>
          </MetadataListItem>
          <MetadataListItem label="Personal data records">
            <Text color={redacted ? "secondary" : "primary"}>{recordsSummary}</Text>
          </MetadataListItem>
          <MetadataListItem label="Likely consequences">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : assessment.likelyConsequences
                ? <WrittenText>{assessment.likelyConsequences}</WrittenText>
                : <Text color="secondary">Not recorded</Text>}
          </MetadataListItem>
          <MetadataListItem label="Measures taken">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : assessment.measuresTaken
                ? <WrittenText>{assessment.measuresTaken}</WrittenText>
                : <Text color="secondary">Not recorded</Text>}
          </MetadataListItem>
          <MetadataListItem label="DPO or contact point">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : assessment.dpoContact
                ? <Text>{assessment.dpoContact}</Text>
                : <Text color="secondary">Not recorded</Text>}
          </MetadataListItem>
        </MetadataList>
      </Region>

      <Divider />

      <Region title="GDPR Article 33 checklist" meta={`${art33Checked.size} of ${art33Items.length} complete`}>
        <List aria-label="GDPR Article 33 checklist" hasDividers edge="flush">
          {art33Items.map((item) => (
            <ListItem
              key={item.id}
              label={(
                <StatusMark
                  form={art33Checked.has(item.id) ? "on" : "plain"}
                  label={item.label}
                  detail={item.citation || undefined}
                />
              )}
            />
          ))}
        </List>
      </Region>

      <Divider />

      <Region title="GDPR Article 34 checklist" meta={`${art34Checked.size} of ${art34Items.length} complete`}>
        <List aria-label="GDPR Article 34 checklist" hasDividers edge="flush">
          {art34Items.map((item) => (
            <ListItem
              key={item.id}
              label={(
                <StatusMark
                  form={art34Checked.has(item.id) ? "on" : "plain"}
                  label={item.label}
                  detail={item.citation || undefined}
                />
              )}
            />
          ))}
        </List>
      </Region>
    </VStack>
  );
}

function DetailsTab({
  incident,
  canManage,
  redacted,
  narrow,
  unpinningId,
  onUnpinEngagement,
  onCompleteFollowUp,
}: {
  incident: IncidentDetail;
  canManage: boolean;
  redacted: boolean;
  narrow: boolean;
  unpinningId: string | null;
  onUnpinEngagement: (engagementId: string) => void;
  onCompleteFollowUp: (followUp: IncidentFollowUp) => void;
}) {
  return (
    <VStack gap={6}>
      <Region title="Affected systems and links">
        <MetadataList orientation="vertical" label={narrow ? { position: "top" } : undefined}>
          <MetadataListItem label="Affected systems">
            {incident.affectedSystems.length === 0 ? (
              <Text color="secondary">None recorded</Text>
            ) : (
              <VStack gap={1}>
                {incident.affectedSystems.map((system) => (
                  <HStack key={system.id} gap={1.5} wrap="wrap" vAlign="center">
                    {canManage ? (
                      <Link href={workspaceHref("program-scope", { entry: system.id })} hasUnderline>
                        {system.name}
                      </Link>
                    ) : (
                      <Text>{system.name}</Text>
                    )}
                    {system.kind && <Text type="supporting" color="secondary">· {system.kind}</Text>}
                  </HStack>
                ))}
              </VStack>
            )}
          </MetadataListItem>
          <MetadataListItem label="Linked controls">
            {incident.linkedControls.length === 0 ? (
              <Text color="secondary">None linked</Text>
            ) : (
              <VStack gap={1}>
                {incident.linkedControls.map((control) => (
                  canManage ? (
                    <Link key={control.id} href={workspaceHref("controls", { control: control.id })} hasUnderline>
                      {control.title}
                    </Link>
                  ) : (
                    <Text key={control.id}>{control.title}</Text>
                  )
                ))}
              </VStack>
            )}
          </MetadataListItem>
          <MetadataListItem label="Linked risks">
            {incident.linkedRisks.length === 0 ? (
              <Text color="secondary">None linked</Text>
            ) : (
              <VStack gap={1}>
                {incident.linkedRisks.map((risk) => (
                  canManage ? (
                    <Link key={risk.id} href={workspaceHref("risk-register")} hasUnderline>
                      {risk.title}
                    </Link>
                  ) : (
                    <Text key={risk.id}>{risk.title}</Text>
                  )
                ))}
              </VStack>
            )}
          </MetadataListItem>
          <MetadataListItem label="Linked evidence">
            {incident.linkedDocuments.length === 0 ? (
              <Text color="secondary">None linked</Text>
            ) : (
              <VStack gap={1}>
                {incident.linkedDocuments.map((doc) => (
                  canManage ? (
                    <Link key={doc.id} href={workspaceHref("evidence", { section: "documents", document: doc.id })} hasUnderline>
                      {doc.title}
                    </Link>
                  ) : (
                    <Text key={doc.id}>{doc.title}</Text>
                  )
                ))}
              </VStack>
            )}
          </MetadataListItem>
          <MetadataListItem label="Audit engagements">
            {incident.engagements.length === 0 ? (
              <Text color="secondary">Not pinned to an engagement</Text>
            ) : (
              <VStack gap={2}>
                {incident.engagements.map((pin) => (
                  <HStack key={pin.engagementId} gap={2} justify="between" vAlign="center" wrap="wrap">
                    <VStack gap={0.5}>
                      <Link href={workspaceHref("engagements", { engagement: pin.engagementId })} hasUnderline>
                        {pin.title}
                      </Link>
                      <Text type="supporting" color="secondary">
                        {pin.redactRestrictedFields ? "Restricted fields redacted" : "Full record shared"} · Pinned <DateText value={pin.pinnedAt} withTime />
                      </Text>
                    </VStack>
                    {canManage && (
                      <MoreMenu
                        label={`More actions for ${pin.title}`}
                        alignment="end"
                        size="sm"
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
                  </HStack>
                ))}
              </VStack>
            )}
          </MetadataListItem>
        </MetadataList>
      </Region>

      <Divider />

      <Region title="Closing review and learning">
        <MetadataList orientation="vertical" label={narrow ? { position: "top" } : undefined}>
          <MetadataListItem label="Root cause">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : incident.rootCause
                ? <WrittenText>{incident.rootCause}</WrittenText>
                : <Text color="secondary">Not recorded yet</Text>}
          </MetadataListItem>
          <MetadataListItem label="Corrective actions">
            {incident.correctiveActions
              ? <WrittenText>{incident.correctiveActions}</WrittenText>
              : <Text color="secondary">Not recorded yet</Text>}
          </MetadataListItem>
          <MetadataListItem label="Lessons learned">
            {redacted
              ? <Text color="secondary">Redacted for audit review.</Text>
              : incident.lessonsLearned
                ? <WrittenText>{incident.lessonsLearned}</WrittenText>
                : <Text color="secondary">Not recorded yet</Text>}
          </MetadataListItem>
          <MetadataListItem label="Reporter">
            <Person person={incident.reporter} emptyLabel="No reporter recorded" />
          </MetadataListItem>
          <MetadataListItem label="Detected">
            <DateText value={incident.detectedAt} withTime />
          </MetadataListItem>
          <MetadataListItem label="Reported">
            <DateText value={incident.reportedAt} withTime />
          </MetadataListItem>
          {incident.containedAt && (
            <MetadataListItem label="Contained">
              <DateText value={incident.containedAt} withTime />
            </MetadataListItem>
          )}
          {incident.resolvedAt && (
            <MetadataListItem label="Resolved">
              <DateText value={incident.resolvedAt} withTime />
            </MetadataListItem>
          )}
          {incident.closedAt && (
            <MetadataListItem label="Closed">
              <DateText value={incident.closedAt} withTime />
            </MetadataListItem>
          )}
        </MetadataList>
      </Region>

      <Divider />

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
          <List aria-label="Follow-up items" hasDividers edge="flush">
            {incident.followUpItems.map((item) => (
              <ListItem
                key={item.id}
                label={<Text>{item.title}</Text>}
                description={(
                  <VStack gap={1}>
                    <HStack gap={3} paddingInlineStart={4} vAlign="center" justify="between" wrap="wrap">
                      <HStack gap={4} vAlign="center" wrap="wrap">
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
                      </HStack>
                      {canManage && item.status === "open" && (
                        <MoreMenu
                          label={`More actions for ${item.title}`}
                          alignment="end"
                          size="sm"
                          items={[
                            {
                              id: "complete",
                              label: "Mark completed",
                              onClick: () => onCompleteFollowUp(item),
                            },
                          ]}
                        />
                      )}
                    </HStack>
                    {item.completionNote && (
                      <VStack paddingInlineStart={4}>
                        <Text type="supporting" color="secondary">{item.completionNote}</Text>
                      </VStack>
                    )}
                  </VStack>
                )}
              />
            ))}
          </List>
        )}
      </Region>
    </VStack>
  );
}

function ActivityTab({
  access,
  incidentId,
  narrow,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  incidentId: string;
  narrow: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [cursors, setCursors] = useState<string[]>([]);
  const activeCursor = cursors.at(-1) ?? null;
  const query = useIncidentActivityPage(access, incidentId, activeCursor, true, onAccessChange);
  const page = query.data;
  const events = page?.events ?? [];
  const pageNumber = cursors.length + 1;

  const columns: TableColumn<IncidentActivityEvent>[] = narrow
    ? [{
      key: "event",
      header: "Event",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (event) => (
        <VStack gap={1}>
          <Text>
            {activityKindLabel(event.kind)}
            {event.auditEngagementTitle ? ` · ${event.auditEngagementTitle}` : ""}
          </Text>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <Person person={event.member} inline />
            <Text type="supporting" color="secondary">· <DateText value={event.recordedAt} withTime /></Text>
          </HStack>
        </VStack>
      ),
    }]
    : [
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
      <VStack gap={3}>
        {query.isError && (
          <Banner
            status={page ? "warning" : "error"}
            role="alert"
            title={page ? "Activity could not be refreshed." : "Activity could not be loaded."}
            description={page
              ? (query.loadedAt
                ? <>Showing events loaded at <DateText value={new Date(query.loadedAt).toISOString()} withTime />.</>
                : "Showing the last loaded events.")
              : undefined}
            endContent={<Button label="Retry" variant="secondary" onClick={query.retry} />}
          />
        )}
        {!page && query.isLoading ? (
          <VStack gap={2} aria-busy="true" aria-label="Loading activity">
            <Skeleton width="100%" height="var(--spacing-10)" />
            <Skeleton width="100%" height="var(--spacing-10)" />
          </VStack>
        ) : events.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No activity recorded yet"
            description="Changes and audit reads for this incident appear here."
          />
        ) : (
          <VStack gap={3} className="oc-whole-times">
            <Table
              aria-label="Incident activity"
              aria-busy={query.isFetching}
              data={events}
              idKey="id"
              columns={columns}
              density="compact"
              dividers="rows"
              hasHover
              verticalAlign="middle"
            />
            {(pageNumber > 1 || page?.nextBefore !== null) && (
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
            )}
          </VStack>
        )}
      </VStack>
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
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const canManage = meets(access, MANAGE_INCIDENTS_REQUIRES);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const { syncSavedIncident, syncAfterTimelineAppend, syncAfterFollowUpChange } = useIncidentCacheSync(access);

  const detail = useIncidentDetail(access, incidentId, onAccessChange);
  const incident = detail.data?.incident ?? null;
  const settings = detail.data?.settings;

  const [drawer, setDrawer] = useState<DetailDrawer>(null);
  const [singleFact, setSingleFact] = useState<SingleFactAction | null>(null);
  const [completingFollowUp, setCompletingFollowUp] = useState<IncidentFollowUp | null>(null);
  const [unpinningId, setUnpinningId] = useState<string | null>(null);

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
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      toast.failed("Could not remove incident from engagement.");
    },
  });

  const backHref = incidentsBreadcrumbHref(route.from);
  const crumbs = (
    <Breadcrumbs label="Incident navigation">
      <BreadcrumbItem href={backHref}>Incidents</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{incident?.reference ?? "Incident"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (detail.unavailable) {
    return (
      <DetailFrame>
        <VStack gap={4}>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Incident unavailable"
            description="Your workspace access changed while reading this incident."
            actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
          />
        </VStack>
      </DetailFrame>
    );
  }

  if (detail.notFound) {
    return (
      <DetailFrame>
        <VStack gap={4}>
          {crumbs}
          <EmptyState
            headingLevel={1}
            title="Incident not found"
            description="It may not exist, or it may not be shared with you."
            actions={<Button label="Back to incidents" variant="secondary" href={backHref} />}
          />
        </VStack>
      </DetailFrame>
    );
  }

  if (!incident) {
    return (
      <DetailFrame>
        <VStack gap={4}>
          {crumbs}
          {detail.isError ? (
            <Banner
              status="error"
              role="alert"
              title="Could not load incident."
              endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
            />
          ) : (
            <DetailSkeleton />
          )}
        </VStack>
      </DetailFrame>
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
      ? <Button label="Close incident" variant="primary" onClick={() => setDrawer("close")} />
      : <Button label="Add timeline entry" variant="primary" onClick={() => setDrawer("timeline")} />
    : undefined;

  const menuItems: MoreMenuProps["items"] = canManage
    ? [
      ...(incident.state !== "closed"
        ? [
          ...(incident.state === "resolved"
            ? [{ id: "timeline", label: "Add timeline entry", onClick: () => setDrawer("timeline") }]
            : []),
          { id: "edit", label: "Edit incident", onClick: () => setDrawer("edit") },
          { id: "owner", label: "Change owner", onClick: () => setSingleFact("owner") },
          { id: "severity", label: "Change severity", onClick: () => setSingleFact("severity") },
        ]
        : []),
      {
        id: "state",
        label: incident.state === "closed" ? "Reopen incident" : "Change status",
        onClick: () => setSingleFact("state"),
      },
      ...(incident.state !== "closed"
        ? [{
          id: "breach",
          label: hasBreach ? "Update breach assessment" : "Flag as personal data breach",
          onClick: () => setDrawer("breach"),
        }]
        : []),
      { id: "engagement", label: "Pin to engagement", onClick: () => setSingleFact("engagement") },
      ...(incident.state !== "closed"
        ? [
          { type: "divider" as const },
          { id: "close", label: "Close incident", onClick: () => setDrawer("close") },
        ]
        : []),
    ]
    : [];

  const summaryLine = incident.description
    || [incident.reference, INCIDENT_KIND_LABELS[incident.kind], incident.isExercise ? "Exercise" : null]
      .filter(Boolean)
      .join(" · ");

  const recordRedacted = incident.breachAssessment?.restrictedFieldsRedacted === true
    || incident.breach?.restrictedFieldsRedacted === true
    || (!canManage && incident.engagements.some((pin) => pin.redactRestrictedFields));

  return (
    <DetailFrame>
      <VStack gap={6}>
        <VStack gap={2}>
          {crumbs}
          <PageHeader
            title={incident.title}
            description={summaryLine}
            headingRef={headingRef}
            primaryAction={primaryAction}
            secondaryActions={menuItems.length > 0
              ? <PageHeaderMenu label={`More actions for ${incident.title}`} items={menuItems} />
              : undefined}
          />
        </VStack>

        {detail.isError ? (
          <Banner
            status="warning"
            role="alert"
            title="Incident could not be refreshed."
            description={detail.loadedAt
              ? <>Showing record loaded at <DateText value={new Date(detail.loadedAt).toISOString()} withTime />.</>
              : "Showing the last loaded record."}
            endContent={<Button label="Retry" variant="secondary" onClick={detail.retry} />}
          />
        ) : recordRedacted && (
          <>
            <VStack gap={1}>
              <HStack gap={2} vAlign="center">
                <Icon icon="info" size="sm" color="secondary" />
                <Text weight="semibold">Restricted fields redacted for audit review</Text>
              </HStack>
              <Text color="secondary">
                Sensitive personal data breach details and internal root-cause notes are hidden by the engagement's redaction setting.
              </Text>
            </VStack>
            <Divider />
          </>
        )}

        <MetadataList
          columns={narrow ? "single" : 5}
          orientation="vertical"
          label={{ position: "top" }}
        >
          <MetadataListItem label="Status">
            <IncidentStateText state={incident.state} />
          </MetadataListItem>
          <MetadataListItem label="Owner">
            <Person person={incident.owner} operator={incident.ownerActive ? undefined : false} />
          </MetadataListItem>
          <MetadataListItem label="Severity">
            <IncidentSeverityText severity={incident.severity} settings={settings} />
          </MetadataListItem>
          <MetadataListItem label="Detected">
            <DateText value={incident.detectedAt} withTime />
          </MetadataListItem>
          {hasBreach ? (
            <MetadataListItem label="72-hour deadline">
              <BreachClockText breach={incident.breachAssessment ?? incident.breach} />
            </MetadataListItem>
          ) : (
            <MetadataListItem label="Affected systems">
              {incident.affectedSystems.length === 0
                ? <Text color="secondary">None recorded</Text>
                : <Text>{incident.affectedSystems.length === 1 ? "1 system" : `${incident.affectedSystems.length} systems`}</Text>}
            </MetadataListItem>
          )}
        </MetadataList>

        <Divider />

        <TabList
          role="tablist"
          value={activeTab}
          onChange={(value) => selectTab(value as IncidentTab)}
          hasDivider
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

        {activeTab === "timeline" && (
          <VStack id="incident-panel-timeline" role="tabpanel" aria-label="Timeline">
            <TimelineTab
              access={access}
              incident={incident}
              canManage={canManage}
              onAddEntry={() => setDrawer("timeline")}
              onAccessChange={onAccessChange}
            />
          </VStack>
        )}

        {activeTab === "breach" && hasBreach && (
          <VStack id="incident-panel-breach" role="tabpanel" aria-label="Breach assessment">
            <BreachAssessmentTab
              assessment={incident.breachAssessment}
              settings={settings}
              canManage={canManage && incident.state !== "closed"}
              narrow={narrow}
              onUpdate={() => setDrawer("breach")}
            />
          </VStack>
        )}

        {activeTab === "details" && (
          <VStack id="incident-panel-details" role="tabpanel" aria-label="Details">
            <DetailsTab
              incident={incident}
              canManage={canManage}
              redacted={recordRedacted}
              narrow={narrow}
              unpinningId={unpinningId}
              onUnpinEngagement={(engagementId) => unpinMutation.mutate(engagementId)}
              onCompleteFollowUp={setCompletingFollowUp}
            />
          </VStack>
        )}

        {activeTab === "activity" && (
          <VStack id="incident-panel-activity" role="tabpanel" aria-label="Activity">
            <ActivityTab
              access={access}
              incidentId={incident.id}
              narrow={narrow}
              onAccessChange={onAccessChange}
            />
          </VStack>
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
      </VStack>
    </DetailFrame>
  );
}
