import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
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
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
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
import { useMissingInput } from "../ui/forms/useMissingInput";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";

type Opened = { kind: "days" } | { kind: "add" } | { kind: "archive"; system: OffboardingSystem };

export function deadlineText(days: number): string {
  if (days === 0) return translate("offboardingSetupDrawer.byTheEndOfTheEndDate");
  return translate("offboardingSetupDrawer.withinDays", { count: days, value: inlineCount(days) });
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
  const { t } = useTranslation("people");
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
          onScopeError(failure);
          closeAfterRefusal(failure, () => setOpened(null));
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
  const { showMissing, missingStatus } = useMissingInput(
    opened?.kind === "days" ? (parsedDays >= 0 && parsedDays <= 30 ? null : ["days", t("offboardingSetupDrawer.enter0To30Days")])
      : opened?.kind !== "add" ? null
        : !name.trim() ? ["name", checklist ? t("offboardingSetupDrawer.enterAName") : t("offboardingSetupDrawer.nameTheSystem")]
          : name.trim().length > TITLE_MAX ? ["name", t("offboardingSetupDrawer.nameLimit", { value: inlineCount(TITLE_MAX) })]
            : checklist && !ownerMemberId ? ["owner", t("offboardingSetupDrawer.chooseAnOwner")]
              : checklist && !(dueOffsetDays >= 0 && dueOffsetDays <= 365) ? ["days", t("offboardingSetupDrawer.enter0To365Days")]
                : null,
    opened,
  );

  return (
    <>
      <InfoDrawer
        title={hasChecklist ? t("offboardingSetupDrawer.offboardingSettings") : t("offboardingSetupDrawer.systemsDeadline")}
        isOpen={isOpen && opened === null}
        isBusy={busy}
        onClose={onClose}
      >
        <PeekBlock
          title={hasChecklist ? t("offboardingSetupDrawer.accessDeadline") : t("offboardingSetupDrawer.deadline")}
          actions={settings && (
            <Button label={t("offboardingSetupDrawer.change")} variant="secondary"
              onClick={() => { setDays(String(settings.removalDays)); setError(""); setOpened({ kind: "days" }); }} />
          )}
        >
          {settings ? (
            <Text>
              {settings.isDefault ? t("offboardingSetupDrawer.defaultDeadline", { deadline: deadlineText(settings.removalDays) })
                : t("offboardingSetupDrawer.deadlineText", { deadline: deadlineText(settings.removalDays) })}
            </Text>
          ) : <Text color="secondary">{t("offboardingSetupDrawer.loading")}</Text>}
        </PeekBlock>
        <PeekBlock title={t("offboardingSetupDrawer.connectedCount", { value: inlineCount(connectors.length) })}>
          {connectors.length === 0 ? (
            <Text color="secondary">
              {t("offboardingSetupDrawer.noConnectedSystems")}
            </Text>
          ) : (
            <Rows aria-label={t("offboardingSetupDrawer.connectedSystems")}>
              {connectors.map((connector) => (
                <ListRow
                  key={connector.key}
                  title={(
                    <Mark kind="connector" id={connector.provider} inline lazy>
                      <bdi>{connector.name}</bdi>
                      <Text as="span" color="secondary" weight="normal">{" · "}<bdi>{connector.targetName}</bdi></Text>
                    </Mark>
                  )}
                  meta={<InlineFacts items={[<Fragment key="run">{t("offboardingSetupDrawer.lastLeaverCheck")} <DateText value={connector.lastRunAt} withTime /></Fragment>]} />}
                />
              ))}
            </Rows>
          )}
        </PeekBlock>
        <PeekBlock
          title={t("offboardingSetupDrawer.manualCount", { value: inlineCount(active.length) })}
          actions={(
            <>
              <Button label={t("offboardingSetupDrawer.addSystem")} variant="secondary" onClick={() => startAdd("system")} />
              <Button label={t("offboardingSetupDrawer.addChecklistItem")} variant="secondary" onClick={() => startAdd("checklist")} />
            </>
          )}
        >
          {active.length === 0 ? (
            <Text color="secondary">
              {t("offboardingSetupDrawer.manualSystemsHint")}
            </Text>
          ) : (
            <Rows aria-label={hasChecklist ? t("offboardingSetupDrawer.trackedByHand") : t("offboardingSetupDrawer.systemsTrackedByHand")}>
              {active.map((system) => (
                <ListRow
                  key={system.id}
                  title={<Text><bdi>{system.name}</bdi></Text>}
                  meta={<InlineFacts items={system.kind === "checklist"
                    ? [t("offboardingSetupDrawer.ownedBy", { person: personFact(system.owner) }), deadlineText(system.dueOffsetDays),
                      system.ownerEligible ? null : t("offboardingSetupDrawer.ownerNoLongerEligible"), system.evidenceRequired ? t("offboardingSetupDrawer.evidenceRequired") : t("offboardingSetupDrawer.evidenceOptional")]
                    : [system.kind === "shared_account" ? t("offboardingSetupDrawer.sharedAccountRotateCredentials") : t("offboardingSetupDrawer.removeTheAccount")]} />}
                  menu={<MoreMenu alignment="end" label={t("offboardingSetupDrawer.actions", { name: system.name })}
                    items={[{ label: t("offboardingSetupDrawer.archive"), onClick: () => { setError(""); setOpened({ kind: "archive", system }); } }]} />}
                  keepsMenuSlot
                />
              ))}
            </Rows>
          )}
        </PeekBlock>
      </InfoDrawer>

      <OverlayPresence value={opened?.kind === "days" ? true : null}>
        <FormDialog
          title={t("offboardingSetupDrawer.deadlineForRemovingAccess")}
          onClose={close}
          onSubmit={() => run((signal) => saveRemovalDays(access, parsedDays, signal), t("offboardingSetupDrawer.deadlineSaved"),
            (code) => code === "offboarding_removal_days_invalid" ? t("offboardingSetupDrawer.enter0To30Days") : t("offboardingSetupDrawer.couldNotSaveTheDeadlineTryAgain"))}
          submitLabel={t("offboardingSetupDrawer.saveDeadline")}
          isSubmitting={busy}
          onMissing={showMissing}
          error={error || undefined}
        >
          <TextInput
            label={t("offboardingSetupDrawer.daysAfterTheEndDate")} status={missingStatus("days")}
            labelTooltip={t("offboardingSetupDrawer.zeroDaysHint")}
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
          title={checklist ? t("offboardingSetupDrawer.addChecklistItem") : t("offboardingSetupDrawer.addASystem")}
          onClose={close}
          onSubmit={() => run(create, checklist ? t("offboardingSetupDrawer.checklistItemAdded") : t("offboardingSetupDrawer.systemAdded"),
            (code) => {
              if (code === "offboarding_system_name_taken") return checklist ? t("offboardingSetupDrawer.anotherItemHasThisName") : t("offboardingSetupDrawer.anotherSystemHasThisName");
              if (code === "offboarding_system_limit") return checklist ? t("offboardingSetupDrawer.archiveAnItemBeforeAddingAnother") : t("offboardingSetupDrawer.archiveASystemBeforeAddingAnother");
              return checklist ? t("offboardingSetupDrawer.couldNotAddTheItemTryAgain") : t("offboardingSetupDrawer.couldNotAddTheSystemTryAgain");
            })}
          submitLabel={checklist ? t("offboardingSetupDrawer.addChecklistItem") : t("offboardingSetupDrawer.addSystem")}
          isSubmitting={busy}
          onMissing={showMissing}
          error={error || undefined}
        >
          <TextInput label={t("offboardingSetupDrawer.name")} status={missingStatus("name")} placeholder={checklist ? t("offboardingSetupDrawer.laptopReturn") : t("offboardingSetupDrawer.forExamplePayrollPortal")}
            value={name} onChange={setName} isDisabled={busy} />
          {checklist ? (
            <>
              <PersonPicker access={access} role="operator" capability="program_management" reach="workspace"
                label={t("offboardingSetupDrawer.owner")} status={missingStatus("owner")} value={ownerMemberId} onChange={setOwner} onAuthFailure={onScopeError} isRequired isDisabled={busy} />
              <TextInput label={t("offboardingSetupDrawer.daysAfterTheEndDate")} status={missingStatus("days")} inputMode="numeric" value={offset} onChange={setOffset}
                labelTooltip={t("offboardingSetupDrawer.enter0ForTheEndDateItself")} isDisabled={busy} />
              <CheckboxInput label={t("offboardingSetupDrawer.requireEvidence")} description={t("offboardingSetupDrawer.requireATicketLinkOrOtherReference")}
                value={required} onChange={setRequired} isDisabled={busy} />
              <Text color="secondary">{t("offboardingSetupDrawer.newDepartureHint")}</Text>
            </>
          ) : (
            <RadioList label={t("offboardingSetupDrawer.whatToConfirm")} value={kind} isDisabled={busy}
              onChange={(value) => setKind(value === "shared_account" ? "shared_account" : "system")}>
              <RadioListItem value="system" label={t("offboardingSetupDrawer.theLeaverSAccountWasRemoved")}
                description={t("offboardingSetupDrawer.individualAccountHint")} />
              <RadioListItem value="shared_account" label={t("offboardingSetupDrawer.theCredentialsWereRotated")}
                description={t("offboardingSetupDrawer.sharedAccountHint")} />
            </RadioList>
          )}
        </FormDrawer>
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "archive" ? opened.system : null}>
        {(system) => (
          <ConfirmDialog
            title={t("offboardingSetupDrawer.archiveName", { name: system.name })}
            description={system.kind === "checklist"
              ? t("offboardingSetupDrawer.archiveItemHint")
              : t("offboardingSetupDrawer.archiveSystemHint")}
            actionLabel={system.kind === "checklist" ? t("offboardingSetupDrawer.archiveItem") : t("offboardingSetupDrawer.archiveSystem")}
            actionVariant="destructive"
            isBusy={busy}
            error={error || undefined}
            onClose={close}
            onConfirm={() => run((signal) => archiveSystem(access, system.id, signal),
              system.kind === "checklist" ? t("offboardingSetupDrawer.itemArchived") : t("offboardingSetupDrawer.systemArchived"),
              () => system.kind === "checklist" ? t("offboardingSetupDrawer.couldNotArchiveTheItemTryAgain") : t("offboardingSetupDrawer.couldNotArchiveTheSystemTryAgain"))}
          />
        )}
      </OverlayPresence>
    </>
  );
}
