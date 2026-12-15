import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { personFact } from "../ui/Person";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { InlineFacts, Rows, RowSummary } from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import {
  addSystem,
  archiveSystem,
  saveRemovalDays,
  type OffboardingConnector,
  type OffboardingSettings,
  type OffboardingSystem,
  type NewSystem,
} from "./offboardingTransport";
import { peopleKeys } from "./queries";

type Opened = { kind: "days" } | { kind: "add" } | { kind: "archive"; system: OffboardingSystem };

export function deadlineText(days: number): string {
  if (days === 0) return "By the end of the end date";
  return `Within ${days === 1 ? "1 day" : `${days} days`} of the end date`;
}

/**
 * DESIGN.md pattern 4 (settings in a side panel): what the Leavers tab checks. How many days after the end date access
 * must be removed, the connected systems whose leaver checks prove removals, and the systems and shared accounts the team
 * tracks by hand, each confirmed per leaver. Every change applies at once.
 */
export default function OffboardingSetupDrawer({
  access,
  isOpen,
  settings,
  systems,
  connectors,
  onClose,
  onScopeError,
}: {
  access: WorkspaceAccess;
  isOpen: boolean;
  settings: OffboardingSettings | undefined;
  systems: OffboardingSystem[];
  connectors: OffboardingConnector[];
  onClose: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [opened, setOpened] = useState<Opened | null>(null);
  const [days, setDays] = useState("");
  const [name, setName] = useState("");
  const [kind, setKind] = useState<NewSystem["kind"]>("system");
  const [ownerMemberId, setOwner] = useState("");
  const [offset, setOffset] = useState("0");
  const [required, setRequired] = useState(true);
  const checklist = kind === "checklist";
  const dueOffsetDays = /^\d{1,3}$/.test(offset.trim()) ? Number(offset) : NaN;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);
  const hasChecklist = systems.some((system) => system.kind === "checklist");
  const active = systems.filter((system) => !system.archivedAt);

  const close = () => { if (!running.current) { setOpened(null); setError(""); } };
  const run = <T,>(work: (signal: AbortSignal) => Promise<T>, done: string, fallback: (code: string | undefined) => string) => {
    if (running.current) return;
    const controller = new AbortController();
    running.current = controller;
    setBusy(true);
    setError("");
    void work(withRequestTimeout(controller.signal)).then(
      () => {
        if (controller.signal.aborted) return;
        void queryClient.invalidateQueries({ queryKey: peopleKeys.leavers(access) });
        toast.done(done);
        setOpened(null);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ControlScopeError || isAuthError(failure)) {
          setOpened(null);
          onScopeError(failure);
          return;
        }
        setError(fallback(apiErrorCode(failure)));
      },
    ).finally(() => {
      if (running.current === controller) running.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  };

  const startAdd = (next: "system" | "checklist") => {
    setName("");
    setKind(next);
    setOwner("");
    setOffset("0");
    setRequired(true);
    setError("");
    setOpened({ kind: "add" });
  };
  const create = (signal: AbortSignal) => addSystem(access, kind === "checklist"
    ? { name: name.trim(), kind, ownerMemberId, dueOffsetDays, evidenceRequired: required }
    : { name: name.trim(), kind }, signal);

  const parsedDays = /^\d{1,2}$/.test(days.trim()) ? Number(days.trim()) : NaN;

  return (
    <>
      <InfoDrawer
        title={hasChecklist ? "Offboarding settings" : "Systems & deadline"}
        subtitle={hasChecklist ? "Access removal and checklist items" : "What every leaver's access is checked against"}
        isOpen={isOpen && opened === null}
        isBusy={busy}
        onClose={onClose}
      >
        <PeekBlock
          title={hasChecklist ? "Access deadline" : "Deadline"}
          actions={settings && (
            <Button label="Change" variant="secondary"
              onClick={() => { setDays(String(settings.removalDays)); setError(""); setOpened({ kind: "days" }); }} />
          )}
        >
          {settings ? (
            <Text>
              {deadlineText(settings.removalDays)}, in UTC{settings.isDefault ? " (the default)" : ""}. Set it to what your
              access policy promises. Removal later than that stays late.
            </Text>
          ) : <Text color="secondary">Loading…</Text>}
        </PeekBlock>
        <PeekBlock title={`Connected systems (${connectors.length})`}>
          {connectors.length === 0 ? (
            <Text color="secondary">
              No connector with a leaver check has run yet. Connect Google Workspace, Slack, JumpCloud or another identity
              system and an HR system, and each run proves removals on its own.
            </Text>
          ) : (
            <Rows aria-label="Connected systems">
              {connectors.map((connector) => (
                <RowSummary
                  key={connector.key}
                  title={<Text><bdi>{connector.name} · {connector.targetName}</bdi></Text>}
                  meta={<InlineFacts items={[<Fragment key="run">Last leaver check <DateText value={connector.lastRunAt} withTime /></Fragment>]} />}
                />
              ))}
            </Rows>
          )}
        </PeekBlock>
        <PeekBlock
          title={`Tracked by hand (${active.length})`}
          actions={(
            <>
              <Button label="Add system" variant="secondary" onClick={() => startAdd("system")} />
              <Button label="Add checklist item" variant="secondary" onClick={() => startAdd("checklist")} />
            </>
          )}
        >
          {active.length === 0 ? (
            <Text color="secondary">
              Add the systems without a connector that people have accounts in, such as payroll or the office door system,
              and shared accounts whose passwords must change when someone leaves. Each leaver then needs a confirmation for
              each one.
            </Text>
          ) : (
            <Rows aria-label={hasChecklist ? "Tracked by hand" : "Systems tracked by hand"}>
              {active.map((system) => (
                <RowSummary
                  key={system.id}
                  title={<Text><bdi>{system.name}</bdi></Text>}
                  meta={<InlineFacts items={system.kind === "checklist"
                    ? [`Owner ${personFact(system.owner)}`, deadlineText(system.dueOffsetDays),
                      system.ownerEligible ? null : "Owner no longer eligible", system.evidenceRequired ? "Evidence required" : "Evidence optional"]
                    : [system.kind === "shared_account" ? "Shared account: rotate credentials" : "Remove the account"]} />}
                  menu={<MoreMenu alignment="end" label={`Actions for ${system.name}`}
                    items={[{ label: "Archive", onClick: () => { setError(""); setOpened({ kind: "archive", system }); } }]} />}
                  keepsMenuSlot
                />
              ))}
            </Rows>
          )}
        </PeekBlock>
      </InfoDrawer>

      <OverlayPresence value={opened?.kind === "days" ? true : null}>
        <FormDialog
          title="Deadline for removing access"
          onClose={close}
          onSubmit={() => run((signal) => saveRemovalDays(access, parsedDays, signal), "Deadline saved.",
            (code) => code === "offboarding_removal_days_invalid" ? "Enter 0 to 30 days." : "Could not save the deadline. Try again.")}
          submitLabel="Save deadline"
          isSubmitting={busy}
          disabledReason={!(parsedDays >= 0 && parsedDays <= 30) ? "Enter 0 to 30 days." : undefined}
          error={error || undefined}
        >
          <TextInput
            label="Days after the end date"
            description="0 means by the end of the end date itself. Most access policies say 1."
            inputMode="numeric"
            value={days}
            onChange={setDays}
            isDisabled={busy}
          />
        </FormDialog>
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "add" ? true : null}>
        <FormDrawer
          isDirty={Boolean(name || ownerMemberId || offset !== "0" || !required || kind === "shared_account")}
          title={checklist ? "Add checklist item" : "Add a system"}
          onClose={close}
          onSubmit={() => run(create, checklist ? "Checklist item added." : "System added.",
            (code) => {
              if (code === "offboarding_system_name_taken") return checklist ? "Another item has this name." : "Another system has this name.";
              if (code === "offboarding_system_limit") return checklist ? "Archive an item before adding another." : "Archive a system before adding another.";
              return checklist ? "Could not add the item. Try again." : "Could not add the system. Try again.";
            })}
          submitLabel={checklist ? "Add checklist item" : "Add system"}
          isSubmitting={busy}
          disabledReason={!name.trim() ? checklist ? "Enter a name." : "Name the system."
            : name.trim().length > TITLE_MAX ? `Keep the name to ${TITLE_MAX} characters.`
              : checklist && !ownerMemberId ? "Choose an owner."
                : checklist && !(dueOffsetDays >= 0 && dueOffsetDays <= 365) ? "Enter 0 to 365 days." : undefined}
          error={error || undefined}
        >
          <TextInput label="Name" placeholder={checklist ? "Laptop return" : "For example Payroll portal"}
            value={name} onChange={setName} isDisabled={busy} />
          {checklist ? (
            <>
              <PersonPicker access={access} role="operator" capability="program_management" reach="workspace"
                label="Owner" value={ownerMemberId} onChange={setOwner} onAuthFailure={onScopeError} isRequired isDisabled={busy} />
              <TextInput label="Days after the end date" inputMode="numeric" value={offset} onChange={setOffset}
                description="Enter 0 for the end date itself. Deadlines use UTC." isDisabled={busy} />
              <CheckboxInput label="Require evidence" description="Require a ticket, link or other reference to confirm completion."
                value={required} onChange={setRequired} isDisabled={busy} />
              <Text color="secondary">Only new departures are included. The owner coordinates the task. Any program manager except the leaver can confirm it.</Text>
            </>
          ) : (
            <RadioList label="What to confirm" value={kind} isDisabled={busy}
              onChange={(value) => setKind(value === "shared_account" ? "shared_account" : "system")}>
              <RadioListItem value="system" label="The leaver's account was removed"
                description="A system the person had their own account in." />
              <RadioListItem value="shared_account" label="The credentials were rotated"
                description="A shared or service account the person could use." />
            </RadioList>
          )}
        </FormDrawer>
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "archive" ? opened.system : null}>
        {(system) => (
          <ConfirmDialog
            title={`Archive ${system.name}?`}
            description={system.kind === "checklist"
              ? "New departures will no longer include this item. Existing tasks and confirmations stay."
              : "People who leave after today are no longer checked against it. Confirmations already recorded stay."}
            actionLabel={system.kind === "checklist" ? "Archive item" : "Archive system"}
            actionVariant="destructive"
            isBusy={busy}
            error={error || undefined}
            onClose={close}
            onConfirm={() => run((signal) => archiveSystem(access, system.id, signal),
              system.kind === "checklist" ? "Item archived." : "System archived.",
              () => system.kind === "checklist" ? "Could not archive the item. Try again." : "Could not archive the system. Try again.")}
          />
        )}
      </OverlayPresence>
    </>
  );
}
