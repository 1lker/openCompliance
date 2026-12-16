import { formatInlineCount } from "../i18n/workspaceAdmin";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useControlSectionLevel, useControlSubsectionLevel } from "../controls/outline";
import type { Control } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { EmptyState, Facts, InlineFacts, ListRow, PageFailure, RecordPages, Region, Rows } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { scopeHref } from "./route";
import ScopeAssignmentForm from "./ScopeAssignmentForm";
import { personInSentence } from "./ScopeRecords";
import {
  assignScopeEntry,
  listScopeAssignments,
  removeScopeLink,
  type ScopeAssignment,
  type ScopeEntry,
} from "./transport";
import { usePagedScopeRecords } from "./useScopeRecords";

export default function ControlScopeAssignments({
  access, control, needsReload, onAccessError, onStaleControl, onReloadControl, onMappingChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  onAccessError: (failure: unknown) => void;
  onStaleControl: () => void;
  onMappingChange?: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const { t } = useTranslation("controls-frameworks");
  const scopeKinds = { system: t("scopeSystem"), entity: t("scopeEntity"), environment: t("scopeEnvironment") };
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const { id, revision } = control;
  const read = useCallback((before: string | null, signal: AbortSignal) => listScopeAssignments(access, id, before, signal), [access, id]);
  const records = usePagedScopeRecords(read, onAccessError);
  const [formOpen, setFormOpen] = useState(false);
  const [inspected, setInspected] = useState<ScopeAssignment | null>(null);
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const [error, setError] = useState("");
  const pending = useRef(false);
  const assignButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const canManage = !control.retirement && meets(access, MANAGE_CONTROL_REQUIRES);
  const canOpenProgramScope = !lacksViewCapability(access, "program-scope");
  const formVisible = !needsReload && canManage && formOpen;
  const needsReloadRef = useRef(needsReload);
  needsReloadRef.current = needsReload;

  useLayoutEffect(() => {
    const wasOpen = hadForm.current;
    hadForm.current = formVisible;
    if (wasOpen && !formVisible) {
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : assignButton.current));
    }
  }, [formVisible]);

  async function act(run: (signal: AbortSignal) => Promise<unknown>, reload = false) {
    const signal = records.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await run(signal);
    } catch (failure) {
      if (signal.aborted || records.rejectScope(failure)) return;
      if (!reload && failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed") {
        onStaleControl();
        setFormOpen(false);
      } else {
        setError(reload ? t("couldNotLoadTheCurrentControlRevision") : t("couldNotSaveTheScopeAssignmentTryAgain"));
      }
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  function save(entries: ScopeEntry[]) {
    if (needsReload || !formOpen || !records.page || entries.length === 0) return;
    void act(async (signal) => {
      const created: ScopeAssignment[] = [];
      const existing: ScopeAssignment[] = [];
      try {
        for (const entry of entries) {
          const result = await assignScopeEntry(access, id, revision, entry, withRequestTimeout(signal));
          if (signal.aborted) return;
          (result.status === 201 ? created : existing).push(result.link);
        }
      } finally {
        if (!signal.aborted) {
          if (created.length) onMappingChange?.();
          records.add(created);
          records.replace(existing);
        }
      }
      setFormOpen(false);
      if (entries.length === 1) {
        toast.done(created.length === 0 ? t("scopeEntryAlreadyAssigned") : t("scopeEntryAssigned"));
      } else {
        toast.done(t("assigned1ScopeEntries", { value: formatCount(entries.length) }));
      }
    });
  }

  function unassign(link: ScopeAssignment) {
    if (!records.page || needsReload || !canManage) return;
    void act(async (signal) => {
      try {
        await removeScopeLink(access, id, link.id, withRequestTimeout(signal));
        if (signal.aborted) return;
        onMappingChange?.();
        records.forget(link.id);
        setInspected((current) => (current?.id === link.id ? null : current));
        toast.done(t("unassigned1", { value: link.scopeEntry.name }));
      } catch (failure) {
        if (signal.aborted || records.rejectScope(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) {
          onMappingChange?.();
          records.forget(link.id);
          setInspected((current) => (current?.id === link.id ? null : current));
          toast.done(t("recordWasAlreadyUnassigned", { value: link.scopeEntry.name }));
          return;
        }
        toast.failed(t("couldNotUnassign1", { value: link.scopeEntry.name }), { retry: () => unassign(link) });
      }
    });
  }

  return (
    <Region
      title={t("scopeAssignments")}
      level={sectionLevel}
      headingId="scope-assignments-heading"
      actions={!needsReload && records.page && canManage ? (
        <Button
          ref={assignButton}
          label={t("assignScopeEntry")}
          variant="secondary"
          isDisabled={records.status === "loading" || formOpen}
          onClick={() => { setError(""); setFormOpen(true); }}
        />
      ) : undefined}
    >
      {needsReload && (
        <Banner status="warning" role="alert" title={t("theControlRevisionChanged")}
          description={error || t("reloadTheCurrentRevisionThenChooseTheScope")}
          endContent={<Button ref={reloadButton} label={t("reloadControlRevision")} variant="secondary" isLoading={busy}
            isDisabled={records.status === "loading"} onClick={() => void act(onReloadControl, true)} />} />
      )}
      <OverlayPresence value={formVisible}>
        <ScopeAssignmentForm access={access} controlTitle={control.title} busy={busy} error={error} onAccessError={onAccessError}
          save={save} cancel={() => setFormOpen(false)} />
      </OverlayPresence>
      <OverlayPresence value={inspected}>
        {(target) => (
          <InfoDrawer
            title={target.scopeEntry.name}
            subtitle={scopeKinds[target.scopeEntry.kind]}
            isOpen
            onClose={() => setInspected(null)}
            footer={canOpenProgramScope ? (
              <Button
                label={t("openInProgramScope")}
                variant="secondary"
                href={scopeHref({ filter: "active", entryId: target.scopeEntry.id })}
              />
            ) : undefined}
          >
            <Facts placement="peek" aria-label={t("scopeAssignmentDetails")}>
              <MetadataListItem label={t("kind")}>{scopeKinds[target.scopeEntry.kind]}</MetadataListItem>
              <MetadataListItem label={t("assignedBy")}>{personInSentence(target.linkedBy)}</MetadataListItem>
              <MetadataListItem label={t("assignedOn")}><DateText value={target.linkedAt} withTime /></MetadataListItem>
              <MetadataListItem label={t("controlRevision")}>{t("revisionNumber", { value: formatInlineCount(target.controlRevision) })}</MetadataListItem>
            </Facts>
            <PeekBlock title={t("description")}>
              <WrittenText as="p">{target.scopeEntry.description}</WrittenText>
            </PeekBlock>
          </InfoDrawer>
        )}
      </OverlayPresence>
      {records.page?.items.length ? (
        <Rows aria-label={t("controlScopeAssignments")}>
          {records.page.items.map((link) => {
            const metaText = t("assignmentDate", { value: scopeKinds[link.scopeEntry.kind], second: formatDate(link.linkedAt) });
            return (
              <ListRow
                key={link.id}
                title={<Text as="span">{link.scopeEntry.name}</Text>}
                meta={(
                  <InlineFacts
                    items={[
                      scopeKinds[link.scopeEntry.kind],
                      <>{t("assigned")} <DateText value={link.linkedAt} /></>,
                    ]}
                  />
                )}
                metaTitle={metaText}
                href={canOpenProgramScope ? scopeHref({ filter: "active", entryId: link.scopeEntry.id }) : undefined}
                onActivate={() => setInspected(link)}
                menu={canManage && !needsReload ? (
                  <Button
                    label={t("unassign")}
                    variant="ghost"
                    aria-label={t("unassign1", { value: link.scopeEntry.name })}
                    isDisabled={busy || formOpen}
                    onClick={() => unassign(link)}
                  />
                ) : undefined}
              />
            );
          })}
        </Rows>
      ) : records.page && (
        <EmptyState
          headingLevel={subsectionLevel}
          variant="first-use"
          placement="region"
          hint={canManage
            ? t("assignSystemsTeamsOrEnvironmentsCoveredByThis")
            : t("noProgramScopeEntriesAreAssignedToThis")}
        >
          {t("noScopeAssignments")}
        </EmptyState>
      )}
      {!records.page && records.status === "loading" && <RegionSkeleton label={t("loadingScopeAssignments")} rows={2} />}
      {!records.page && records.status === "error" && (
        <PageFailure kind="load" title={t("couldNotLoadScopeAssignments")} onRetry={records.retry} />
      )}
      <RecordPages label={t("scopeAssignmentPages")} page={records.pageNumber} hasMore={records.hasMore}
        pageSize={REGISTER_PAGE_SIZE} itemCount={records.page?.items.length ?? 0}
        isDisabled={busy || formOpen || !records.settled} onChange={records.goTo}
        failure={records.page && records.status === "error"
          ? { title: t("couldNotLoadMoreScopeAssignments"), onRetry: records.retry }
          : undefined} />
    </Region>
  );
}
