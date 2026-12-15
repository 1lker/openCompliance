import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ActivateFrameworksDialog } from "../framework-packs/ActivateFrameworksDialog";
import { packKeys, packsQuery } from "../framework-packs/queries";
import { activatePacks, packKey, type PackSummary } from "../framework-packs/transport";
import { setupChecklistKeys } from "../home/setupChecklist";
import { workspaceHref } from "../routes/paths";
import { isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useIsCompact } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import {
  ActionLink, Actions, ContentStack, DividerRow, DividerRows, ItemLines, Page, PageFailure, ProseMeasure, Region, RowWithAction,
} from "../ui/layout";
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

const STEP_LABELS = ["Company", "Frameworks", "Systems", "Next steps"] as const;
const NEXT_STEPS_INDEX = PROFILE_STEPS.length;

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
  const query = useQuery(programProfileQuery(access));
  const packs = useQuery(packsQuery(access));
  const refused = [query.error, packs.error].find((error): error is ApiError => isAuthError(error));
  useEffect(() => {
    if (refused) onAccessChange(refused);
  }, [refused, onAccessChange]);

  if (query.isPending) return <WorkspacePending view="program-profile" />;
  if (query.isError) {
    return (
      <Page type="settings">
        <PageFailure kind="load" headingLevel={2} title="Could not load the company profile"
          isRetrying={query.isFetching} onRetry={() => void query.refetch()} />
      </Page>
    );
  }
  return (
    <ProfileSteps
      key={query.dataUpdatedAt === 0 ? "new" : "loaded"}
      access={access}
      profile={query.data}
      packs={packs.data}
      packsFailed={packs.isError}
      onRetryPacks={() => void packs.refetch()}
    />
  );
}

function ProfileSteps({ access, profile, packs, packsFailed, onRetryPacks }: {
  access: WorkspaceAccess;
  profile: ProgramProfile | null;
  packs: PackSummary[] | undefined;
  packsFailed: boolean;
  onRetryPacks: () => void;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const isWide = !useIsCompact();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const [active, setActive] = useState(() => stepIndex(profile));
  const [answers, setAnswers] = useState<ProgramAnswers>(profile?.answers ?? EMPTY_ANSWERS);
  const [chosen, setChosen] = useState<string[] | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [failure, setFailure] = useState<string>();
  const requestIds = useRef(new Map<string, string>());
  const reached = Math.max(active, stepIndex(profile));

  useEffect(() => {
    headingRef.current?.focus();
  }, [active]);

  const suggestions = suggestedFrameworks(answers);
  const suggestedKeys = new Set(suggestions.map((entry) => entry.framework));
  const inactive = (packs ?? []).filter((pack) => !pack.active);
  const activeNames = (packs ?? []).filter((pack) => pack.active).map((pack) => pack.name);
  const selected = chosen ?? inactive.filter((pack) => pack.origin === "shipped" && suggestedKeys.has(pack.framework)).map(packKey);
  const selectedPacks = inactive.filter((pack) => selected.includes(packKey(pack)));

  const save = useMutation({
    mutationFn: ({ step, signal }: { step: ProfileStep; signal: AbortSignal }) =>
      saveProgramProfile(access, step, answers, signal),
    onSuccess: (saved) => {
      queryClient.setQueryData(programProfileKeys.read(access), saved);
    },
  });

  const activate = useMutation({
    mutationFn: (signal: AbortSignal) => activatePacks(access, selectedPacks, requestIds.current, signal),
    onSettled: () => Promise.all([
      queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true }),
      queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true }),
    ]),
  });

  const busy = save.isPending || activate.isPending;

  async function saveStep(step: ProfileStep) {
    setFailure(undefined);
    try {
      await save.mutateAsync({ step, signal: withRequestTimeout(new AbortController().signal) });
      setActive(PROFILE_STEPS.indexOf(step) + 1);
    } catch (error) {
      if (!isAuthError(error)) setFailure("Could not save this step. Your answers are still here; try again.");
    }
  }

  async function confirmActivation() {
    try {
      const activated = await activate.mutateAsync(withRequestTimeout(new AbortController().signal));
      setConfirming(false);
      setChosen([]);
      const [only] = activated;
      toast.done(activated.length === 1 && only ? `${only.name} activated` : `${activated.length} frameworks activated`);
      await saveStep("frameworks");
    } catch {
      // The dialog stays open and shows the failure; the frameworks activated before it stay active.
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    if (active === 1 && selectedPacks.length > 0) {
      setConfirming(true);
      return;
    }
    const step = PROFILE_STEPS[active];
    if (step) void saveStep(step);
  }

  const change = (patch: Partial<ProgramAnswers>) => setAnswers((current) => ({ ...current, ...patch }));

  const stepper = (
    <Stepper activeStep={active} label="Company profile steps" orientation={isWide ? "horizontal" : "vertical"}
      onStepClick={(index) => {
        if (index <= reached && !busy) {
          setFailure(undefined);
          setActive(index);
        }
      }}>
      {STEP_LABELS.map((label, index) => (
        <Step key={label} step={index} label={label} isDisabled={index > reached} />
      ))}
    </Stepper>
  );

  const banner = failure ? <Banner status="error" role="alert" title={failure} /> : undefined;
  const footer = (
    <Actions>
      {active > 0 && (
        <Button label="Back" variant="ghost" isDisabled={busy} onClick={() => { setFailure(undefined); setActive(active - 1); }} />
      )}
      <Button type="submit" variant="primary" label="Continue" isLoading={busy} />
    </Actions>
  );

  let body;
  if (active === 0) {
    body = (
      <FormLayout defaultOptionality="optional">
        <RadioList label="How many people work for the company?" description="Employees and contractors together."
          value={answers.headcount ?? ""} isDisabled={busy}
          onChange={(value) => change({ headcount: value as ProgramAnswers["headcount"] })}>
          {Object.entries(HEADCOUNT_LABELS).map(([key, label]) => <RadioListItem key={key} value={key} label={label} />)}
        </RadioList>
        <RadioList label="Where does the team work?" value={answers.workModel ?? ""} isDisabled={busy}
          onChange={(value) => change({ workModel: value as ProgramAnswers["workModel"] })}>
          {Object.entries(WORK_MODEL_LABELS).map(([key, label]) => <RadioListItem key={key} value={key} label={label} />)}
        </RadioList>
        <ListAnswer label="Where are your customers or the people whose data you hold?" labels={MARKET_LABELS}
          value={answers.markets} isDisabled={busy} onChange={(markets) => change({ markets })} />
        <ListAnswer label="Which of these do you handle?" description="Each brings frameworks of its own."
          labels={DATA_KIND_LABELS} value={answers.dataKinds} isDisabled={busy} onChange={(dataKinds) => change({ dataKinds })} />
      </FormLayout>
    );
  } else if (active === 1) {
    body = packsFailed ? (
      <PageFailure kind="load" headingLevel={3} title="Could not load the frameworks" isRetrying={false} onRetry={onRetryPacks} />
    ) : !packs ? (
      <Text color="secondary">Loading the frameworks…</Text>
    ) : (
      <ContentStack>
        {activeNames.length > 0 && (
          <Text color="secondary">Already active: {activeNames.join(", ")}.</Text>
        )}
        <CheckboxList label="Frameworks to activate" isDisabled={busy} hasDividers value={selected}
          description="Suggested from your answers. Activating lists a framework's requirements; it creates no controls."
          onChange={setChosen}>
          {[...inactive].sort((a, b) => Number(suggestedKeys.has(b.framework)) - Number(suggestedKeys.has(a.framework)))
            .map((pack) => {
              const reason = pack.origin === "shipped" ? suggestions.find((entry) => entry.framework === pack.framework)?.reason : undefined;
              return (
                <CheckboxListItem key={packKey(pack)} value={packKey(pack)} label={pack.name}
                  description={reason ? `Suggested: ${reason}` : undefined} />
              );
            })}
        </CheckboxList>
      </ContentStack>
    );
  } else if (active === 2) {
    body = (
      <FormLayout defaultOptionality="optional">
        <ListAnswer label="How does the team sign in to work tools?" labels={IDENTITY_PROVIDER_LABELS}
          value={answers.identityProviders} isDisabled={busy} onChange={(identityProviders) => change({ identityProviders })} />
        <ListAnswer label="Where do you host applications and data?" labels={CLOUD_PROVIDER_LABELS}
          value={answers.cloudProviders} isDisabled={busy} onChange={(cloudProviders) => change({ cloudProviders })} />
        <ListAnswer label="Where does your source code live?" labels={CODE_HOST_LABELS}
          value={answers.codeHosts} isDisabled={busy} onChange={(codeHosts) => change({ codeHosts })} />
        <ListAnswer label="Which HR system holds your people list?" labels={HR_SYSTEM_LABELS}
          value={answers.hrSystems} isDisabled={busy} onChange={(hrSystems) => change({ hrSystems })} />
        <ListAnswer label="How are laptops managed?" labels={DEVICE_MANAGEMENT_LABELS}
          value={answers.deviceManagement} isDisabled={busy} onChange={(deviceManagement) => change({ deviceManagement })} />
      </FormLayout>
    );
  }

  const connectors = suggestedConnectors(profile?.answers ?? answers);
  const nextRows: { key: string; lead: string; supporting: string; href: string; label: string; view: Parameters<typeof lacksViewCapability>[1] }[] = [
    ...connectors.map((connector) => ({
      key: `connector-${connector.key}`,
      lead: connector.name,
      supporting: "Turn on its connector so its tests collect evidence.",
      href: workspaceHref(connector.view),
      label: `Set up ${connector.name}`,
      view: connector.view,
    })),
    {
      key: "starter-controls",
      lead: "Starter controls",
      supporting: "Adopt the controls your active frameworks need, each with an owner.",
      href: workspaceHref("controls", { starter: "frameworks" }),
      label: "Add starter controls",
      view: "controls",
    },
    {
      key: "starter-risks",
      lead: "Starter risks",
      supporting: "Start the risk register from common risks for a company like yours.",
      href: workspaceHref("risk-register"),
      label: "Open risks",
      view: "risk-register",
    },
    {
      key: "policies",
      lead: "Policies",
      supporting: "Start your policies from the shipped templates.",
      href: workspaceHref("policies"),
      label: "Open policies",
      view: "policies",
    },
  ];

  return (
    <Page type="settings" headingRef={headingRef} notice={banner}
      description="Tell us what the company is and runs. Your answers suggest the frameworks and connectors that fit; you can change them any time.">
      {stepper}
      {active < NEXT_STEPS_INDEX ? (
        <ProseMeasure>
          <form noValidate onSubmit={submit}>
            <ContentStack>
              <Heading level={2}>{STEP_LABELS[active]}</Heading>
              {body}
              {footer}
            </ContentStack>
          </form>
        </ProseMeasure>
      ) : (
        <Region title="Next steps" headingId="program-profile-next">
          <ContentStack>
            <DividerRows as="ol" aria-labelledby="program-profile-next">
              {nextRows.map((row) => (
                <DividerRow key={row.key}>
                  <RowWithAction
                    summary={<ItemLines lead={<Text as="span" type="label">{row.lead}</Text>} supporting={<Text type="supporting" color="secondary">{row.supporting}</Text>} />}
                    action={lacksViewCapability(access, row.view)
                      ? <Text type="supporting" color="secondary">An operator with access to it does this.</Text>
                      : <ActionLink href={row.href} label={row.label} />}
                  />
                </DividerRow>
              ))}
            </DividerRows>
            <Actions>
              <Button label="Back" variant="ghost" onClick={() => setActive(NEXT_STEPS_INDEX - 1)} />
              <Button label="Go to Home" variant="primary" href={workspaceHref("overview")} />
            </Actions>
          </ContentStack>
        </Region>
      )}
      {confirming && (
        <ActivateFrameworksDialog
          names={selectedPacks.map((pack) => pack.name)}
          requirementCount={selectedPacks.length === 1 ? selectedPacks[0]?.requirementCount : undefined}
          isIso={selectedPacks.length === 1 && selectedPacks[0]?.framework === "iso-iec-27001"}
          isBusy={busy}
          error={activate.isError ? "Could not activate every framework. The ones activated stay active; try again." : undefined}
          onConfirm={() => void confirmActivation()}
          onCancel={() => { if (!busy) setConfirming(false); }}
        />
      )}
    </Page>
  );
}
