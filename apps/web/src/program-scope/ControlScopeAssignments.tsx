import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { Fragment, useCallback, useLayoutEffect, useRef, useState, type MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { useControlSectionLevel, useControlSubsectionLevel } from "../controls/outline";
import type { Control } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Facts, InlineFacts, Region, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { scopeHref } from "./route";
import ScopeAssignmentForm from "./ScopeAssignmentForm";
import { personInSentence, ScopePageActions } from "./ScopeRecords";
import {
  assignScopeEntry,
  listScopeAssignments,
  removeScopeLink,
  scopeKinds,
  type ScopeAssignment,
  type ScopeEntry,
} from "./transport";
import { useScopeRecords } from "./useScopeRecords";

function isPlainClick(event: MouseEvent) {
  return !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey && event.button === 0;
}

export default function ControlScopeAssignments({
  access, control, needsReload, onAccessError, onStaleControl, onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  onAccessError: (failure: unknown) => void;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const { id, revision } = control;
  const read = useCallback((before: string | null, signal: AbortSignal) => listScopeAssignments(access, id, before, signal), [access, id]);
  const records = useScopeRecords(read, onAccessError);
  const [formOpen, setFormOpen] = useState(false);
  const [inspected, setInspected] = useState<ScopeAssignment | null>(null);
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const [error, setError] = useState("");
  const pending = useRef(false);
  const assignButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const cursor = records.page?.nextBefore ?? null;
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
        setError(reload ? "Could not load the current control revision." : "Could not save the scope assignment. Try again.");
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
      let created = 0;
      for (const entry of entries) {
        const result = await assignScopeEntry(access, id, revision, entry, withRequestTimeout(signal));
        if (signal.aborted) return;
        records.remember(result.link);
        if (result.status === 201) created += 1;
      }
      setFormOpen(false);
      if (entries.length === 1) {
        toast.done(created === 0 ? "Scope entry already assigned." : "Scope entry assigned.");
      } else {
        toast.done(`Assigned ${entries.length} scope entries.`);
      }
    });
  }

  function unassign(link: ScopeAssignment) {
    if (!records.page || needsReload || !canManage) return;
    void act(async (signal) => {
      try {
        await removeScopeLink(access, id, link.id, withRequestTimeout(signal));
        if (signal.aborted) return;
        records.forget(link.id);
        setInspected((current) => (current?.id === link.id ? null : current));
        toast.done(`Unassigned ${link.scopeEntry.name}.`);
      } catch (failure) {
        if (signal.aborted || records.rejectScope(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) {
          records.forget(link.id);
          setInspected((current) => (current?.id === link.id ? null : current));
          toast.done(`${link.scopeEntry.name} was already unassigned.`);
          return;
        }
        toast.failed(`Could not unassign ${link.scopeEntry.name}.`, { retry: () => unassign(link) });
      }
    });
  }

  return (
    <Region
      title="Scope assignments"
      level={sectionLevel}
      headingId="scope-assignments-heading"
      actions={!needsReload && records.page && canManage ? (
        <Button
          ref={assignButton}
          label="Assign scope entry"
          variant="secondary"
          isDisabled={records.status === "loading" || formOpen}
          onClick={() => { setError(""); setFormOpen(true); }}
        />
      ) : undefined}
    >
      {needsReload && (
        <Banner status="warning" role="alert" title="The control revision changed."
          description={error || "Reload the current revision, then choose the scope entry again."}
          endContent={<Button ref={reloadButton} label="Reload control revision" variant="secondary" isLoading={busy}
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
                label="Open in Program scope"
                variant="secondary"
                href={scopeHref({ filter: "active", entryId: target.scopeEntry.id })}
              />
            ) : undefined}
          >
            <WrittenText as="p">{target.scopeEntry.description}</WrittenText>
            <Facts placement="peek" aria-label="Scope assignment details">
              <MetadataListItem label="Kind">{scopeKinds[target.scopeEntry.kind]}</MetadataListItem>
              <MetadataListItem label="Assigned by">{personInSentence(target.linkedBy)}</MetadataListItem>
              <MetadataListItem label="Assigned on"><DateText value={target.linkedAt} withTime /></MetadataListItem>
              <MetadataListItem label="Control revision">Revision {target.controlRevision}</MetadataListItem>
            </Facts>
          </InfoDrawer>
        )}
      </OverlayPresence>
      {records.page?.items.length ? (
        <Rows aria-label="Control scope assignments">
          {records.page.items.map((link) => (
            <ListItem
              key={link.id}
              label={(
                <Link
                  href={scopeHref({ filter: "active", entryId: link.scopeEntry.id })}
                  hasUnderline
                  onClick={(event) => {
                    if (!isPlainClick(event)) return;
                    event.preventDefault();
                    setInspected(link);
                  }}
                >
                  {link.scopeEntry.name}
                </Link>
              )}
              description={(
                <TightStack>
                  <InlineFacts
                    items={[
                      scopeKinds[link.scopeEntry.kind],
                      <Fragment key="assigned">Assigned <DateText value={link.linkedAt} /></Fragment>,
                    ]}
                  />
                  <Text as="p" color="secondary">{link.scopeEntry.description}</Text>
                </TightStack>
              )}
              endContent={canManage && !needsReload ? (
                <MoreMenu
                  label={`More actions for ${link.scopeEntry.name}`}
                  isDisabled={busy || formOpen}
                  items={[{
                    label: "Unassign",
                    variant: "destructive",
                    onClick: () => unassign(link),
                  }]}
                />
              ) : undefined}
            />
          ))}
        </Rows>
      ) : records.page && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No scope assignments"
          description={canManage
            ? "Assign systems, teams, or environments covered by this control."
            : "No program scope entries are assigned to this control."}
        />
      )}
      <ScopePageActions label="scope assignments" status={records.status} hasOlder={cursor !== null}
        disabled={busy || formOpen} load={() => void records.load(cursor)} />
    </Region>
  );
}
