import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { connectorText } from "../connectors/connectorText";
import { useConnectorCoverage } from "../connector-coverage/useConnectorCoverage";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { connectionStatus, setupGuide } from "../connector-coverage/display";
import { GuideLinks } from "../ui/GuideLinks";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import { ActivateFrameworksDialog } from "../framework-packs/ActivateFrameworksDialog";
import { packKeys, packsQuery } from "../framework-packs/queries";
import { activatePacks, packKey, type PackSummary } from "../framework-packs/transport";
import { setupChecklistKeys } from "../home/setupChecklist";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsCompact } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import {
  Actions, ContentStack, InlineRow, ListRow, Page, PageFailure, RowGoEnd, Rows, RowSection,
} from "../ui/layout";
import { entryName, entryPack, frameworkEntries, isEntryActive, type FamilyEntry, type FrameworkEntry } from "../framework-packs/frameworkFamilies";
import { Mark } from "../ui/marks/Mark";
import { WorkspacePending } from "../WorkspaceFeedback";
import { lacksViewCapability } from "../workspace-session/capabilities";
import {
  CLOUD_PROVIDER_LABELS, CODE_HOST_LABELS, DATA_KIND_LABELS, DEVICE_MANAGEMENT_LABELS, HEADCOUNT_LABELS, HR_SYSTEM_LABELS,
  IDENTITY_PROVIDER_LABELS, MARKET_LABELS, PROFILE_STEPS, WORK_MODEL_LABELS, suggestedConnectors, suggestedFrameworks,
} from "./options";
import {
  EMPTY_ANSWERS, firstOpenStep, programProfileKeys, programProfileQuery, saveProgramProfile,
  type ProfileStep, type ProgramAnswers, type ProgramProfile,
} from "./transport";

const STEP_LABELS = ["programProfileView.company", "programProfileView.frameworks", "programProfileView.systems", "programProfileView.nextSteps"] as const;
const NEXT_STEPS_INDEX = PROFILE_STEPS.length;
const NEXT_STEPS_HEADING_ID = "program-profile-next";

function stepIndex(profile: ProgramProfile | null) {
  const open = firstOpenStep(profile);
  return open ? PROFILE_STEPS.indexOf(open) : NEXT_STEPS_INDEX;
}

/** A list answer as checkboxes, every value of `labels` offered in its order. */
function ListAnswer<K extends string>({ label, description, labels, value, onChange, isDisabled }: {
  label: string;
  description?: string;
  labels: Record<K, string>;
  value: readonly K[];
  onChange: (value: K[]) => void;
  isDisabled: boolean;
}) {
  return (
    <CheckboxList label={label} description={description} isOptional isDisabled={isDisabled} value={[...value]}
      onChange={(values) => onChange((Object.keys(labels) as K[]).filter((key) => values.includes(key)))}>
      {(Object.keys(labels) as K[]).map((key) => <CheckboxListItem key={key} value={key} label={labels[key]} />)}
    </CheckboxList>
  );
}

/**
 * The company profile (pattern 3, multi-step setup and first run): what the company is and runs, asked in three
 * saved steps, then a list of what to do next. The answers only suggest frameworks to activate and connectors to turn
 * on; activating a framework still takes its own confirmation, and nothing here creates a control, a risk or a policy.
 * Reload resumes at the first step not saved yet.
 */
export default function ProgramProfileView({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("people");
  const query = useQuery(programProfileQuery(access));
  const [reloads, setReloads] = useState(0);
  const packs = useQuery(packsQuery(access));
  const refused = [query.error, packs.error].find((error): error is ApiError => isAuthError(error));
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);

  if (query.isPending) return <WorkspacePending view="program-profile" />;
  if (query.isError && query.data === undefined) {
    return (
      <Page type="form">
        <PageFailure kind="load" headingLevel={2} title={t("programProfileView.couldNotLoadTheCompanyProfile")}
          isRetrying={query.isFetching} onRetry={() => void query.refetch()} />
      </Page>
    );
  }
  return (
    <ProfileSteps
      key={reloads}
      onAccessChange={onAccessChange}
      access={access}
      profile={query.data ?? null}
      reloaded={reloads > 0}
      onStale={async () => {
        const read = await query.refetch();
        if (read.isError) return false;
        setReloads((count) => count + 1);
        return true;
      }}
      packs={packs.data}
      packsFailed={packs.isError}
      onRetryPacks={() => void packs.refetch()}
    />
  );
}

function ProfileSteps({ access, onAccessChange, profile, reloaded, onStale, packs, packsFailed, onRetryPacks }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  profile: ProgramProfile | null;
  /** The answers were read again because someone else saved the profile first. */
  reloaded: boolean;
  /** Reads the profile again after a stale save; `false` when that read failed and the page kept its answers. */
  onStale: () => Promise<boolean>;
  packs: PackSummary[] | undefined;
  packsFailed: boolean;
  onRetryPacks: () => void;
}) {
  const { t, i18n } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const isWide = !useIsCompact();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [active, setActive] = useState(() => stepIndex(profile));
  const [answers, setAnswers] = useState<ProgramAnswers>(profile?.answers ?? EMPTY_ANSWERS);
  const [selected, setSelected] = useState<string[]>([]);
  const [pending, setPending] = useState<PackSummary[]>([]);
  const [completed, setCompleted] = useState<PackSummary[]>([]);
  const [failure, setFailure] = useState<string | undefined>(
    reloaded ? t("programProfileView.profileReloaded") : undefined,
  );
  /**
   * The revision these answers were read at, kept apart from the query: a refetch while the page is open (such as on
   * window focus) must not move it, or a save would overwrite answers someone else saved meanwhile.
   */
  const [revision, setRevision] = useState(profile?.revision ?? 0);
  const requestIds = useRef(new Map<string, string>());
  const reached = Math.max(active, stepIndex(profile));

  const shownStep = useRef(active);
  useEffect(() => {
    if (shownStep.current === active) return;
    shownStep.current = active;
    if (active === NEXT_STEPS_INDEX) document.getElementById(NEXT_STEPS_HEADING_ID)?.focus();
    else headingRef.current?.focus();
  }, [active]);

  const entries = frameworkEntries(packs ?? []);
  const activeNames = entries.filter(isEntryActive).map(entryName);
  const selectedPacks = entries.flatMap((entry) => entry.kind === "pack" ? [entry.pack]
    : entry.members.flatMap((member) => member.pack ?? []))
    .filter((pack) => !pack.active && selected.includes(packKey(pack)));

  const save = useMutation({
    mutationFn: ({ step, signal }: { step: ProfileStep; signal: AbortSignal }) =>
      saveProgramProfile(access, revision, step, answers, signal),
    onSuccess: (saved) => {
      setRevision(saved.revision);
      queryClient.setQueryData(programProfileKeys.read(access), saved);
    },
  });

  const activate = useMutation({
    mutationFn: async (signal: AbortSignal) => {
      const saved: PackSummary[] = [];
      try {
        return await activatePacks(access, pending, requestIds.current, signal, (pack) => saved.push(pack));
      } catch (error) {
        // A failed list refresh must not make a retry repeat an acknowledged activation.
        setCompleted((previous) => [...previous, ...saved]);
        setPending(pending.slice(saved.length));
        throw error;
      }
    },
    onSettled: () => Promise.all([
      queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true }),
      queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true }),
    ]),
  });

  const busy = save.isPending || activate.isPending;
  const packsReady = active !== 1 || (packs !== undefined && !packsFailed);

  async function saveStep(step: ProfileStep) {
    setFailure(undefined);
    try {
      await save.mutateAsync({ step, signal: withRequestTimeout(new AbortController().signal) });
      setActive(PROFILE_STEPS.indexOf(step) + 1);
    } catch (error) {
      if (isAuthError(error)) return;
      if (apiErrorCode(error) === "revision_changed") {
        if (!(await onStale())) {
          setFailure(translate("programProfileView.reloadFailed"));
        }
        return;
      }
      setFailure(translate("programProfileView.saveFailed"));
    }
  }

  async function confirmActivation() {
    try {
      const activated = await activate.mutateAsync(withRequestTimeout(new AbortController().signal));
      setPending([]);
      setSelected([]);
      const names = activationNames([...completed, ...activated]);
      toast.done(names.length === 1 ? translate("programProfileView.activated", { name: names[0] })
        : translate("programProfileView.activatedCount", { count: names.length, value: inlineCount(names.length) }));
      await saveStep("frameworks");
    } catch {
      // The dialog names the pending packs and the ones already saved.
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || !packsReady) return;
    if (active === 1 && selectedPacks.length > 0) {
      activate.reset();
      setCompleted([]);
      setPending(selectedPacks);
      return;
    }
    const step = PROFILE_STEPS[active];
    if (step) void saveStep(step);
  }

  const change = (patch: Partial<ProgramAnswers>) => setAnswers((current) => ({ ...current, ...patch }));

  const stepper = (
    <Stepper activeStep={active} label={t("programProfileView.companyProfileSteps")} orientation={isWide ? "horizontal" : "vertical"}
      onStepClick={(index) => {
        if (index <= reached && !busy) {
          setFailure(undefined);
          setActive(index);
        }
      }}>
      {STEP_LABELS.map((label, index) => (
        <Step key={label} step={index} label={t(label)} isDisabled={index > reached} />
      ))}
    </Stepper>
  );

  const banner = failure ? <Banner status="error" role="alert" title={failure} /> : undefined;
  const footer = (
    <Actions>
      {active > 0 && (
        <Button label={t("programProfileView.back")} variant="secondary" isDisabled={busy} onClick={() => { setFailure(undefined); setActive(active - 1); }} />
      )}
      <Button type="submit" variant="primary" label={t("programProfileView.continue")} isLoading={busy} isDisabled={!packsReady} />
    </Actions>
  );

  let body;
  if (active === 0) {
    body = (
      <FormLayout defaultOptionality="optional">
        <RadioList label={t("programProfileView.howManyPeopleWorkForTheCompany")} labelTooltip={t("programProfileView.employeesAndContractorsTogether")}
          value={answers.headcount ?? ""} isDisabled={busy}
          onChange={(value) => change({ headcount: value as ProgramAnswers["headcount"] })}>
          {Object.entries(HEADCOUNT_LABELS).map(([key, label]) => <RadioListItem key={key} value={key} label={label} />)}
        </RadioList>
        <RadioList label={t("programProfileView.whereDoesTheTeamWork")} value={answers.workModel ?? ""} isDisabled={busy}
          onChange={(value) => change({ workModel: value as ProgramAnswers["workModel"] })}>
          {Object.entries(WORK_MODEL_LABELS).map(([key, label]) => <RadioListItem key={key} value={key} label={label} />)}
        </RadioList>
        <ListAnswer label={t("programProfileView.markets")} labels={MARKET_LABELS}
          value={answers.markets} isDisabled={busy} onChange={(markets) => change({ markets })} />
        <ListAnswer label={t("programProfileView.whichOfTheseDoYouHandle")} labels={DATA_KIND_LABELS} value={answers.dataKinds} isDisabled={busy} onChange={(dataKinds) => change({ dataKinds })} />
      </FormLayout>
    );
  } else if (active === 1) {
    body = packsFailed ? (
      <PageFailure kind="load" headingLevel={3} title={t("programProfileView.couldNotLoadTheFrameworks")} isRetrying={false} onRetry={onRetryPacks} />
    ) : !packs ? (
      <Text color="secondary">{t("programProfileView.loadingTheFrameworks")}</Text>
    ) : (
      <ContentStack>
        {activeNames.length > 0 && (
          <Text color="secondary">{t("programProfileView.alreadyActive", { names: activeNames.join(", ") })}</Text>
        )}
        <FrameworkChoices entries={entries} answers={answers} selected={selected} onChange={setSelected} busy={busy} />
      </ContentStack>
    );
  } else if (active === 2) {
    body = (
      <FormLayout defaultOptionality="optional">
        <ListAnswer label={t("programProfileView.signInTools")} labels={IDENTITY_PROVIDER_LABELS}
          value={answers.identityProviders} isDisabled={busy} onChange={(identityProviders) => change({ identityProviders })} />
        <ListAnswer label={t("programProfileView.whereDoYouHostApplicationsAndData")} labels={CLOUD_PROVIDER_LABELS}
          value={answers.cloudProviders} isDisabled={busy} onChange={(cloudProviders) => change({ cloudProviders })} />
        <ListAnswer label={t("programProfileView.whereDoesYourSourceCodeLive")} labels={CODE_HOST_LABELS}
          value={answers.codeHosts} isDisabled={busy} onChange={(codeHosts) => change({ codeHosts })} />
        <ListAnswer label={t("programProfileView.whichHRSystemHoldsYourPeopleList")} labels={HR_SYSTEM_LABELS}
          value={answers.hrSystems} isDisabled={busy} onChange={(hrSystems) => change({ hrSystems })} />
        <ListAnswer label={t("programProfileView.howAreLaptopsManaged")} labels={DEVICE_MANAGEMENT_LABELS}
          value={answers.deviceManagement} isDisabled={busy} onChange={(deviceManagement) => change({ deviceManagement })} />
      </FormLayout>
    );
  }

  const connectors = suggestedConnectors(profile?.answers ?? answers);
  const names = activationNames(pending);
  const formatNames = (items: string[]) => new Intl.ListFormat(i18n.language).format(items);
  const activationFailure = completed.length
    ? t("programProfileView.activationPartial", { pending: formatNames(names), active: formatNames(activationNames(completed)) })
    : t("programProfileView.activationFailed", { pending: formatNames(names) });

  return (
    <Page type="form" notice={banner}>
      {stepper}
      {active < NEXT_STEPS_INDEX ? (
        <form noValidate onSubmit={submit}>
          <ContentStack>
            <VisuallyHidden as="h2" ref={headingRef} tabIndex={-1}>{t(STEP_LABELS[active]!)}</VisuallyHidden>
            {body}
            {footer}
          </ContentStack>
        </form>
      ) : (
        <ContentStack>
          <VisuallyHidden as="h2" id={NEXT_STEPS_HEADING_ID} tabIndex={-1}>{t("programProfileView.nextSteps")}</VisuallyHidden>
          {connectors.length > 0
            ? <ConnectorSteps access={access} providers={connectors} onAccessChange={onAccessChange} />
            : <NextSteps access={access} />}
          <Actions>
            <Button label={t("programProfileView.back")} variant="secondary" onClick={() => setActive(NEXT_STEPS_INDEX - 1)} />
            <Button label={t("programProfileView.goToHome")} variant="primary" href={workspaceHref("overview")} />
          </Actions>
        </ContentStack>
      )}
      {pending.length > 0 && (
        <ActivateFrameworksDialog
          showSelection
          names={names}
          requirementCount={names.length === 1 ? pending.reduce((sum, pack) => sum + pack.requirementCount, 0) : undefined}
          isIso={pending.length === 1 && pending[0]?.framework === "iso-iec-27001"}
          isBusy={busy}
          error={activate.isError ? activationFailure : undefined}
          onConfirm={() => void confirmActivation()}
          onCancel={() => { if (!busy) setPending([]); }}
        />
      )}
    </Page>
  );
}

/** A saved profile suggests providers. Only the connection read can say which are connected. */
function ConnectorSteps({ access, providers, onAccessChange }: {
  access: WorkspaceAccess;
  providers: ConnectorProvider[];
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation(["people", "shell-home"]);
  const accessFailure = useCallback((failure: unknown) => {
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const { coverage, status, reload } = useConnectorCoverage(access, accessFailure);
  if (!coverage) {
    return (
      <ContentStack>
        {status === "error"
          ? <PageFailure kind="load" headingLevel={3} title={connectorText("connectors.couldNotLoadConnectorCoverage")} isRetrying={false} onRetry={reload} />
          : <RegionSkeleton label={t("shell-home:loading.loadingConnectors")} rows={providers.length} />}
        <NextSteps access={access} />
      </ContentStack>
    );
  }
  return (
    <NextSteps access={access}>
      {providers.map((provider) => {
        const { label, setup } = providerDisplay[provider];
        const connector = coverage.connectors.find((item) => item.provider === provider);
        const health = connector && connectionStatus(connector).health;
        const href = canOpenProviderSetup(access, provider) ? setup.href ?? undefined : undefined;
        const configured = health && health !== "not_configured";
        const title = href && !configured ? t("programProfileView.setup", { provider: label }) : label;
        let action: ReactNode = <Text type="supporting" color="secondary">{t("programProfileView.askAnAdministratorToSetThisUp")}</Text>;
        if (configured) {
          action = <ConnectorHealthText state={health} iconOnly={health === "verified"} />;
        } else if (href) {
          action = <RowGoEnd />;
        } else if (!setup.href && access.role === "operator") {
          action = <GuideLinks guide={setupGuide(provider)} label={t("programProfileView.setupGuide", { provider: label })} />;
        }
        return (
          <ListRow key={provider} href={href} title={(
            <InlineRow as="span" justify="between">
              <Mark kind="connector" id={provider} inline>{title}</Mark>
              {action}
            </InlineRow>
          )} />
        );
      })}
    </NextSteps>
  );
}

function NextSteps({ access, children }: { access: WorkspaceAccess; children?: ReactNode }) {
  const { t } = useTranslation("people");
  const starters = [
    { view: "controls", title: t("programProfileView.addStarterControls"), hint: t("programProfileView.starterControlsHint"),
      href: workspaceHref("controls", { starter: "frameworks" }) },
    { view: "risk-register", title: t("programProfileView.openRisks"), hint: t("programProfileView.starterRisksHint"),
      href: workspaceHref("risk-register") },
    { view: "policies", title: t("programProfileView.openPolicies"), hint: t("programProfileView.policiesHint"),
      href: workspaceHref("policies") },
  ] as const;
  return (
    <Rows kind="links" aria-labelledby={NEXT_STEPS_HEADING_ID}>
      {children}
      {starters.map(({ view, href, title, hint }) => {
        const allowed = !lacksViewCapability(access, view);
        const meta = allowed ? hint : t("programProfileView.askAnAdministratorToSetThisUp");
        return (
          <ListRow key={view} title={title} href={allowed ? href : undefined} status={allowed && <RowGoEnd />}
            meta={<Text type="supporting" color="secondary" maxLines={1}>{meta}</Text>} metaTitle={meta} />
        );
      })}
    </Rows>
  );
}

/** A batch can contain several packs from one framework. Name it once with the chosen categories. */
function activationNames(packs: PackSummary[]) {
  return frameworkEntries(packs).map((entry) => entry.kind === "pack" ? entry.pack.name
    : `${entry.family.name} (${entry.members.filter((member) => member.pack).map((member) => member.label).join(", ")})`);
}

function FrameworkChoices({ entries, answers, selected, onChange, busy }: {
  entries: FrameworkEntry[];
  answers: ProgramAnswers;
  selected: string[];
  onChange: (keys: string[]) => void;
  busy: boolean;
}) {
  const { t } = useTranslation("people");
  const reasons = new Map(suggestedFrameworks(answers).map(({ framework, reason }) => [framework, reason]));
  const available = entries.filter((entry) => {
    const pack = entryPack(entry);
    return !isEntryActive(entry) && pack && !pack.superseded;
  });
  const reasonFor = (entry: FrameworkEntry) => {
    const pack = entryPack(entry);
    return pack?.origin === "shipped" ? reasons.get(pack.framework) : undefined;
  };
  const suggested = available.filter(reasonFor);
  const others = available.filter((entry) => !reasonFor(entry));
  const update = (keys: string[], values: string[]) => onChange([...selected.filter((key) => !keys.includes(key)), ...values]);

  function categories(entry: FamilyEntry) {
    const members = entry.members.filter((member) => member.pack && (member.pack.active || !member.pack.superseded));
    const keys = members.flatMap((member) => member.pack && !member.pack.active && !member.required ? [packKey(member.pack)] : []);
    if (!keys.length) return null;
    return (
      <CheckboxList key={entry.key} label={entry.family.partsLabel} isDisabled={busy}
        value={members.flatMap(({ pack, required }) => pack && (pack.active || required || selected.includes(packKey(pack))) ? [packKey(pack)] : [])}
        onChange={(values) => update(keys, values.filter((key) => keys.includes(key)))}>
        {members.map(({ pack, label, required, description }) => pack && (
          <CheckboxListItem key={packKey(pack)} value={packKey(pack)} label={label} description={description}
            isDisabled={required || pack.active} />
        ))}
      </CheckboxList>
    );
  }

  function choices(group: FrameworkEntry[], label: string, hidden = false) {
    const keys = group.map((entry) => packKey(entryPack(entry)!));
    return (
      <>
        <CheckboxList label={label} isLabelHidden={hidden} isDisabled={busy} value={selected.filter((key) => keys.includes(key))}
          onChange={(values) => {
            const cleared = group.flatMap((entry) => entry.kind === "family" && !values.includes(packKey(entryPack(entry)!))
              ? entry.members.flatMap(({ pack }) => pack ? [packKey(pack)] : []) : []);
            update([...keys, ...cleared], values);
          }}>
          {group.map((entry) => {
            const pack = entryPack(entry)!;
            const reason = reasonFor(entry);
            return (
              <CheckboxListItem key={entry.key} value={packKey(pack)}
                description={reason && <Text type="supporting" color="secondary" maxLines={1}>{reason}</Text>}
                label={<Mark kind="framework" id={pack.framework} inline>{entryName(entry)}</Mark>} />
            );
          })}
        </CheckboxList>
        {group.map((entry) => entry.kind === "family" && selected.includes(packKey(entryPack(entry)!)) && categories(entry))}
      </>
    );
  }

  return (
    <>
      {entries.map((entry) => entry.kind === "family" && isEntryActive(entry) && categories(entry))}
      {suggested.length > 0 && choices(suggested, t("programProfileView.suggested"))}
      {others.length > 0 && (
        <RowSection label={suggested.length ? t("programProfileView.otherFrameworks") : t("programProfileView.frameworksToActivate")}
          count={others.length} defaultIsOpen={!suggested.length}>
          {choices(others, t("programProfileView.frameworksToActivate"), true)}
        </RowSection>
      )}
    </>
  );
}
