import { BackLink } from "../ui/layout/BackLink";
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
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { connectionStatus, settingsMissing, setupGuide } from "../connector-coverage/display";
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
import { SetupActionRow, SetupGroupHeading, SelectionFooter } from "../ui/RowWithAction";
import { useActionToast } from "../ui/feedback";
import {
  ActionLink, Actions, ContentStack, DividerRow, DividerRows, Page, PageFailure, Region,
} from "../ui/layout";
import { packListName } from "../framework-packs/frameworkFamilies";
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
  const { t, i18n } = useTranslation(["people", "shell-home"]);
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

  const suggestions = suggestedFrameworks(answers);
  const reasons = new Map(suggestions.map(({ framework, reason }) => [framework, reason]));
  const reasonFor = (pack: PackSummary) => pack.origin === "shipped" ? reasons.get(pack.framework) : undefined;
  const inactive = (packs ?? []).filter((pack) => !pack.active);
  const activeNames = (packs ?? []).filter((pack) => pack.active).map((pack) => pack.name);
  const selectedPacks = inactive.filter((pack) => selected.includes(packKey(pack)));
  const names = (items: PackSummary[]) => new Intl.ListFormat(i18n.language).format(items.map(packListName));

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
      const count = completed.length + activated.length;
      toast.done(count === 1 && activated[0] ? translate("programProfileView.activated", { name: activated[0].name })
        : translate("programProfileView.activatedCount", { count, value: inlineCount(count) }));
      await saveStep("frameworks");
    } catch {
      // The dialog stays open and shows the failure; the frameworks activated before it stay active.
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
        <BackLink label={t("programProfileView.back")} variant="secondary" isDisabled={busy} onClick={() => { setFailure(undefined); setActive(active - 1); }} />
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
    const choices = (label: string, group: PackSummary[]) => {
      if (!group.length) return null;
      const keys = new Set(group.map(packKey));
      return (
        <ContentStack>
          <SetupGroupHeading label={label} count={group.length} />
          <CheckboxList label={label} isLabelHidden isDisabled={busy} value={selected.filter((key) => keys.has(key))}
            onChange={(next) => setSelected((previous) => [...previous.filter((key) => !keys.has(key)), ...next])}>
            {group.map((pack) => {
              const reason = reasonFor(pack);
              return (
                <CheckboxListItem key={packKey(pack)} value={packKey(pack)}
                  label={<Mark kind="framework" id={pack.framework} inline>{packListName(pack)}</Mark>}
                  description={reason && <Text type="supporting" color="secondary">{reason}</Text>} />
              );
            })}
          </CheckboxList>
        </ContentStack>
      );
    };
    body = packsFailed ? (
      <PageFailure kind="load" headingLevel={3} title={t("programProfileView.couldNotLoadTheFrameworks")} isRetrying={false} onRetry={onRetryPacks} />
    ) : !packs ? (
      <Text color="secondary">{t("programProfileView.loadingTheFrameworks")}</Text>
    ) : (
      <ContentStack>
        {activeNames.length > 0 && (
          <Text color="secondary">{t("programProfileView.alreadyActive", { names: activeNames.join(", ") })}</Text>
        )}
        <Text type="label">{t("programProfileView.frameworksToActivate")}</Text>
        {choices(connectorText("evidence.suggested"), inactive.filter(reasonFor))}
        {choices(t("programProfileView.otherFrameworks"), inactive.filter((pack) => !reasonFor(pack)))}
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
  const accessFailure = useCallback((error: unknown) => {
    onAccessChange(error instanceof ApiError ? error : undefined);
  }, [onAccessChange]);
  const showConnections = active === NEXT_STEPS_INDEX && connectors.length > 0;
  const { coverage, status, reload } = useConnectorCoverage(access, accessFailure, showConnections);
  const starterRows: { key: string; lead: string; supporting: string; href: string; label: string; view: Parameters<typeof lacksViewCapability>[1] }[] = [
    {
      key: "starter-controls",
      lead: t("programProfileView.starterControls"),
      supporting: t("programProfileView.starterControlsHint"),
      href: workspaceHref("controls", { starter: "frameworks" }),
      label: t("programProfileView.addStarterControls"),
      view: "controls",
    },
    {
      key: "starter-risks",
      lead: t("programProfileView.starterRisks"),
      supporting: t("programProfileView.starterRisksHint"),
      href: workspaceHref("risk-register"),
      label: t("programProfileView.openRisks"),
      view: "risk-register",
    },
    {
      key: "policies",
      lead: t("programProfileView.policies"),
      supporting: t("programProfileView.policiesHint"),
      href: workspaceHref("policies"),
      label: t("programProfileView.openPolicies"),
      view: "policies",
    },
  ];
  const askAdministrator = <Text type="supporting" color="secondary">{t("programProfileView.askAnAdministratorToSetThisUp")}</Text>;

  return (
    <Page type="form" notice={banner}>
      {stepper}
      {active < NEXT_STEPS_INDEX ? (
        <form noValidate onSubmit={submit}>
          <ContentStack>
            <VisuallyHidden as="h2" ref={headingRef} tabIndex={-1}>{t(STEP_LABELS[active]!)}</VisuallyHidden>
            {body}
            {active === 1 && packsReady ? (
              <SelectionFooter
                label={selectedPacks.length
                  ? `${t("programProfileView.frameworksToActivate")} · ${inlineCount(selectedPacks.length)}`
                  : t("programProfileView.noFrameworksSelected")}
                names={names(selectedPacks)}
                actions={footer}
              />
            ) : footer}
          </ContentStack>
        </form>
      ) : (
        <Region title={t("programProfileView.nextSteps")} headingId={NEXT_STEPS_HEADING_ID} isFocusTarget>
          <ContentStack>
            {showConnections && status === "error" && (
              <PageFailure kind="load" headingLevel={3} title={connectorText("connectors.couldNotLoadConnectorCoverage")} isRetrying={false} onRetry={reload} />
            )}
            <DividerRows as="ol" kind="links" aria-labelledby={NEXT_STEPS_HEADING_ID}>
              {connectors.map((provider, index) => {
                const connector = coverage?.connectors.find((item) => item.provider === provider);
                const mark = connector
                  ? <ConnectorHealthText state={connectionStatus(connector).health} settingsMissing={settingsMissing(connector)} />
                  : status === "loading" && <InlineTextSkeleton label={t("shell-home:loading.loadingConnectors")} />;
                return (
                  <DividerRow key={provider}>
                    {index === 0 && <SetupGroupHeading label={connectorText("connectors.connectors")} count={connectors.length} />}
                    <ConnectorRow access={access} provider={provider} fallback={askAdministrator} mark={mark} />
                  </DividerRow>
                );
              })}
              {starterRows.map((row, index) => (
                <DividerRow key={row.key}>
                  {index === 0 && <SetupGroupHeading label={t("programProfileView.starterResources")} count={starterRows.length} />}
                  <SetupActionRow
                    title={<Text as="span" type="label">{row.lead}</Text>}
                    description={<Text type="supporting" color="secondary">{row.supporting}</Text>}
                    action={lacksViewCapability(access, row.view) ? askAdministrator : <ActionLink href={row.href} label={row.label} />}
                  />
                </DividerRow>
              ))}
            </DividerRows>
            <Actions>
              <BackLink label={t("programProfileView.back")} variant="secondary" onClick={() => setActive(NEXT_STEPS_INDEX - 1)} />
              <Button label={t("programProfileView.goToHome")} variant="primary" href={workspaceHref("overview")} />
            </Actions>
          </ContentStack>
        </Region>
      )}
      {pending.length > 0 && (
        <ActivateFrameworksDialog
          names={pending.map(packListName)}
          requirementCount={pending.length === 1 ? pending[0]?.requirementCount : undefined}
          isIso={pending.length === 1 && pending[0]?.framework === "iso-iec-27001"}
          isBusy={busy}
          error={activate.isError ? [
            t("programProfileView.activationFailed"),
            completed.length > 0 && t("programProfileView.activationPartial", { pending: names(pending), active: names(completed) }),
          ].filter(Boolean).join(" ") : undefined}
          onConfirm={() => void confirmActivation()}
          onCancel={() => { if (!busy) setPending([]); }}
        />
      )}
    </Page>
  );
}

/**
 * A connector the systems step named: its mark and name, and where to set it up. A connector with no screen of its
 * own links to its section of the setup guide.
 */
function ConnectorRow({ access, provider, fallback, mark }: { access: WorkspaceAccess; provider: ConnectorProvider; fallback: ReactNode; mark: ReactNode }) {
  const { t } = useTranslation("people");
  const display = providerDisplay[provider];
  const href = display.setup.href;
  let action = fallback;
  if (href && canOpenProviderSetup(access, provider)) {
    action = <ActionLink href={href} label={t("programProfileView.setup", { provider: display.label })} />;
  } else if (!href && access.role === "operator") {
    action = <GuideLinks guide={setupGuide(provider)} label={t("programProfileView.setupGuide", { provider: display.label })} />;
  }
  return (
    <SetupActionRow
      status={mark}
      title={<Mark kind="connector" id={provider}><Text as="span" type="label">{display.label}</Text></Mark>}
      action={action}
    />
  );
}
