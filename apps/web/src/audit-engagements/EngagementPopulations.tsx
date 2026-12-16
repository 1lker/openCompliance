import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isAuthError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { useActionToast } from "../ui/feedback";
import { ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ListRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { PopulationCompletenessText, SampleEvidenceText } from "../ui/status/PopulationCompletenessText";
import {
  drawSamples,
  generatePopulation,
  listPopulations,
  populationExportHref,
  readPopulation,
  releasePopulation,
  type DrawInput,
  type GenerateInput,
  type PopulationGap,
  type PopulationKind,
  type PopulationSource,
  type PopulationSummary,
} from "./populationsTransport";
import { auditEngagementKeys } from "./queries";
import { EngagementApiError, type AuditEngagement } from "./types";

const KIND_LABELS: Record<PopulationKind, string> = {
  github_merged_pull_requests: "Merged pull requests",
  people_joined: "People who joined",
  people_left: "People who left",
};

const GAP_LABELS: Record<PopulationGap["state"], string> = {
  incomplete: "Collection failed",
  not_collected: "Not collected",
  not_connected: "GitHub not connected",
  evidence_unavailable: "Some captures can no longer be read",
};

function plural(count: number, one: string, many = `${one}s`) {
  return `${count.toLocaleString("en")} ${count === 1 ? one : many}`;
}

function populationTitle(population: PopulationSummary) {
  return `${KIND_LABELS[population.kind]} · ${population.sourceLabel}`;
}

function sourceKey(source: PopulationSource) {
  return source.repositoryId ? `${source.kind}:${source.repositoryId}` : source.kind;
}

function sourceLabel(source: PopulationSource) {
  return source.kind === "github_merged_pull_requests"
    ? `Pull requests merged in ${source.label}`
    : `${KIND_LABELS[source.kind]}, from the ${source.label}`;
}

function CompletenessDetail({ population }: { population: PopulationSummary }) {
  const detail = population.completeness === "incomplete"
    ? plural(population.gaps.length, "gap")
    : population.completeness === "unverified" ? "cannot be shown complete" : undefined;
  return <PopulationCompletenessText completeness={population.completeness} detail={detail} />;
}

function SampleFacts({ population }: { population: PopulationSummary }) {
  if (population.sampleCount === 0) return <>No samples yet</>;
  return (
    <>
      {plural(population.sampleCount, "sample")}
      {population.outstandingSamples > 0 ? `, ${population.outstandingSamples.toLocaleString("en")} outstanding` : ""}
    </>
  );
}

/** Generate a population: one source, optionally the engagement control it tests. */
function GenerateDrawer({ access, engagement, sources, controls, isOpen, onClose, onGenerated, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  sources: readonly PopulationSource[];
  controls: readonly { controlId: string; title: string }[];
  isOpen: boolean;
  onClose: () => void;
  onGenerated: (population: PopulationSummary) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [source, setSource] = useState<string>("");
  const [controlId, setControlId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const [openKey, setOpenKey] = useState(isOpen);
  if (openKey !== isOpen) {
    setOpenKey(isOpen);
    if (isOpen) {
      setSource("");
      setControlId(null);
      setError("");
      setSubmitted(false);
    }
  }
  const chosen = sources.find((item) => sourceKey(item) === source);
  const missing = chosen ? undefined : "Choose what the population lists.";

  async function submit() {
    setSubmitted(true);
    if (busy || !chosen) return;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    const control = controlId ? { controlId } : {};
    const input: GenerateInput = chosen.kind === "github_merged_pull_requests" && chosen.repositoryId
      ? { kind: chosen.kind, repositoryId: chosen.repositoryId, ...control }
      : { kind: chosen.kind === "people_left" ? "people_left" : "people_joined", ...control };
    try {
      const response = await generatePopulation(access, engagement.id, input, withRequestTimeout(current.signal));
      if (current.signal.aborted) return;
      onGenerated(response.population);
    } catch (failure: unknown) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      const code = failure instanceof EngagementApiError ? failure.code : undefined;
      setError(
        code === "population_period_not_started" ? "The audit period has not started, so there is nothing to list yet."
          : code === "population_too_large" ? "This source has more than 10,000 items in the period. Narrow the period to list it."
            : code === "engagement_completed" || code === "engagement_revoked"
              ? "Populations cannot be generated after the engagement is completed or revoked."
              : "The population could not be generated. Try again.",
      );
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Generate population"
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Generate population"
      isSubmitting={busy}
      isDirty={source !== "" || controlId !== null}
      disabledReason={submitted ? missing : undefined}
      error={error || undefined}
    >
      <Text as="p" color="secondary">
        The population lists every item of one kind in the audit period. It is frozen when generated: nobody can add
        or remove a row. Generating again makes a new version and keeps this one with its samples.
      </Text>
      <RadioList label="What it lists" value={source} isDisabled={busy} isRequired
        onChange={(value) => { setSource(value); setError(""); }}
        status={submitted && missing ? { type: "error", message: missing } : undefined}>
        {sources.map((item) => (
          <RadioListItem key={sourceKey(item)} value={sourceKey(item)} label={sourceLabel(item)} />
        ))}
      </RadioList>
      {controls.length > 0 && (
        <Selector
          label="Control it tests"
          description="Optional. Name a control of this engagement so the auditor sees which control the sample tests."
          placeholder="No control"
          options={controls.map((control) => ({ value: control.controlId, label: control.title }))}
          value={controlId}
          onChange={(value) => setControlId(value ?? null)}
          hasClear
          isOptional
          isDisabled={busy}
        />
      )}
    </FormDrawer>
  );
}

/** Draw samples: a recorded random draw, or rows picked by number. */
function DrawDrawer({ access, engagementId, population, isOpen, onClose, onDrawn, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  population: PopulationSummary;
  isOpen: boolean;
  onClose: () => void;
  onDrawn: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const left = population.rowCount - population.sampleCount;
  const [method, setMethod] = useState<"random" | "manual">("random");
  const [size, setSize] = useState<number | undefined>(undefined);
  const [seed, setSeed] = useState("");
  const [rows, setRows] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const [openKey, setOpenKey] = useState(isOpen);
  if (openKey !== isOpen) {
    setOpenKey(isOpen);
    if (isOpen) {
      setMethod("random");
      setSize(undefined);
      setSeed("");
      setRows("");
      setError("");
      setSubmitted(false);
    }
  }
  const picked = rows.split(/[\s,]+/).filter(Boolean).map(Number);
  const seedValid = seed === "" || /^[A-Za-z0-9_.:-]{1,128}$/.test(seed);
  const missing = method === "random"
    ? (!size || size < 1 ? "Enter how many rows to draw."
      : size > left ? `Only ${plural(left, "row")} left to sample.`
        : !seedValid ? "Use letters, digits, _ . : or - in the seed, up to 128." : undefined)
    : (picked.length === 0 ? "Enter the row numbers to sample."
      : picked.some((value) => !Number.isInteger(value) || value < 1 || value > population.rowCount)
        ? `Use row numbers from 1 to ${population.rowCount.toLocaleString("en")}.`
        : new Set(picked).size !== picked.length ? "Name each row once." : undefined);

  async function submit() {
    setSubmitted(true);
    if (busy || missing) return;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    const input: DrawInput = method === "random"
      ? { method, size: size ?? 0, ...(seed ? { seed } : {}) }
      : { method, ordinals: picked };
    try {
      await drawSamples(access, engagementId, population.id, input, withRequestTimeout(current.signal));
      if (current.signal.aborted) return;
      onDrawn();
    } catch (failure: unknown) {
      if (current.signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      setError(failure instanceof EngagementApiError && failure.code === "sample_too_large"
        ? "Some of these rows are already sampled, or fewer rows are left. Reload and try again."
        : "The samples could not be recorded. Try again.");
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Draw samples"
      subtitle={populationTitle(population)}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel="Record samples"
      isSubmitting={busy}
      isDirty={size !== undefined || seed !== "" || rows !== ""}
      disabledReason={submitted ? missing : undefined}
      error={error || undefined}
    >
      <Text as="p" color="secondary">
        {plural(left, "row")} of {population.rowCount.toLocaleString("en")} left to sample. The operator sees the
        samples only after you record them. How many to sample is your judgment.
      </Text>
      <RadioList label="How" value={method} isDisabled={busy}
        onChange={(value) => { setMethod(value === "manual" ? "manual" : "random"); setError(""); }}>
        <RadioListItem value="random" label="Random draw"
          description="Recorded with its seed, so anyone with the population file can repeat it." />
        <RadioListItem value="manual" label="Pick rows" description="Name the rows by their number." />
      </RadioList>
      {method === "random" ? (
        <>
          <NumberInput label="Rows to draw" value={size} isIntegerOnly isRequired isDisabled={busy}
            onChange={(value) => setSize(value ?? undefined)} />
          <TextInput label="Seed" value={seed} isOptional isDisabled={busy}
            description="Leave blank for a random seed. Each row is ranked by SHA-256 of seed:population digest:row number."
            onChange={setSeed} />
        </>
      ) : (
        <TextInput label="Row numbers" value={rows} isRequired isDisabled={busy}
          description="Separate with commas, for example 4, 17, 230."
          onChange={setRows} />
      )}
    </FormDrawer>
  );
}

/** One population: what it is, its gaps, its draws and its rows. */
function PopulationPanel({ access, engagement, population, canRelease, onClose, onChanged, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  population: PopulationSummary;
  canRelease: boolean;
  onClose: () => void;
  onChanged: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [drawing, setDrawing] = useState(false);
  const [releasing, setReleasing] = useState(false);
  const [after, setAfter] = useState<number | null>(null);
  const detailKey = [...auditEngagementKeys.population(access, engagement.id, population.id), after] as const;
  const detail = useQuery({
    queryKey: detailKey,
    queryFn: ({ signal }) => readPopulation(engagement.id, population.id, after, withRequestTimeout(signal)),
  });
  const reviewer = access.role === "reviewer";
  const canDraw = reviewer && population.releasedAt !== null && population.rowCount > population.sampleCount;

  async function release() {
    setReleasing(true);
    try {
      await releasePopulation(access, engagement.id, population.id, withRequestTimeout(new AbortController().signal));
      toast.done("Population shared with the audit team");
      onChanged();
    } catch (failure: unknown) {
      if (isAuthError(failure)) onAuthFailure(failure);
      else toast.failed("The population could not be shared. Try again.");
    } finally {
      setReleasing(false);
    }
  }

  const shown = detail.data;
  return (
    <>
      <InfoDrawer
        title={populationTitle(population)}
        subtitle={`Version ${population.version}${population.latest ? "" : " · a newer version exists"}`}
        isOpen
        onClose={onClose}
        isBusy={releasing}
        footer={(
          <>
            <Button label="Download CSV" variant="secondary" href={populationExportHref(engagement.id, population.id)} />
            {canRelease && population.releasedAt === null && (
              <Button label="Share with audit team" variant="primary" isLoading={releasing} onClick={() => void release()} />
            )}
            {canDraw && <Button label="Draw samples" variant="primary" onClick={() => setDrawing(true)} />}
          </>
        )}
      >
        <PeekBlock>
          <Facts
            placement="peek"
            items={[
              { label: "Completeness", value: <CompletenessDetail population={population} /> },
              { label: "Period", value: <><DateText value={population.periodFrom} withTime /> to <DateText value={population.periodUntil} withTime /></> },
              { label: "Rows", value: population.rowCount.toLocaleString("en") },
              { label: "Samples", value: <SampleFacts population={population} /> },
              { label: "Control", value: population.controlTitle ?? undefined },
              { label: "Generated", value: <InlineFacts items={[<Person person={population.generatedBy} inline />, <DateText value={population.generatedAt} withTime />]} /> },
              { label: "Shared with audit team", value: population.releasedAt ? <DateText value={population.releasedAt} withTime /> : "Not shared" },
              { label: "Digest", value: <Identifier value={population.digest} label="population digest" /> },
            ]}
          />
        </PeekBlock>
        <PeekBlock title="Rule">
          <Text as="p" color="secondary">{population.rule}</Text>
          {reviewer && population.rowCount === population.sampleCount && (
            <Text as="p" color="secondary">
              {population.rowCount === 0
                ? "Nothing to sample: no items fall in the period."
                : "Every row is sampled. Nothing is left to draw."}
            </Text>
          )}
        </PeekBlock>
        {population.gaps.length > 0 && (
          <PeekBlock title="Gaps">
            <DividerRows kind="log" aria-label="Gaps in the population">
              {population.gaps.map((gap) => (
                <InlineRow key={`${gap.from}:${gap.state}`}>
                  <Text>{GAP_LABELS[gap.state]}</Text>
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    <DateText value={gap.from} withTime /> to <DateText value={gap.until} withTime />
                  </Text>
                </InlineRow>
              ))}
            </DividerRows>
          </PeekBlock>
        )}
        {shown && shown.draws.length > 0 && (
          <PeekBlock title="Draws">
            <DividerRows kind="log" aria-label="Sample draws">
              {shown.draws.map((draw) => (
                <TightStack key={draw.id}>
                  <InlineFacts items={[
                    draw.method === "random" ? `Random draw of ${draw.size}` : `${plural(draw.size, "row")} picked`,
                    <Person person={draw.drawnBy} inline />,
                    <DateText value={draw.drawnAt} withTime />,
                  ]} />
                  {draw.seed && (
                    <InlineRow>
                      <Text type="supporting" color="secondary">Seed</Text>
                      <Identifier value={draw.seed} label="seed" isWhole />
                      <Text type="supporting" color="secondary">{draw.algorithm}</Text>
                    </InlineRow>
                  )}
                </TightStack>
              ))}
            </DividerRows>
          </PeekBlock>
        )}
        <PeekBlock title="Rows">
          {detail.isError && (
            <PageFailure kind="load" title="The rows could not be loaded" onRetry={() => void detail.refetch()} />
          )}
          {!shown && !detail.isError && <RegionSkeleton label="Loading rows" rows={4} />}
          {shown && (shown.rows.length === 0 ? (
            <Text color="secondary">No items in the period.</Text>
          ) : (
            <ContentStack>
              <Rows kind="log" aria-label="Population rows" listStyle="none">
                {shown.rows.map((row) => (
                  <ListRow
                    key={row.ordinal}
                    title={<><Text hasTabularNumbers color="secondary">{row.ordinal}.</Text> <bdi>{row.label}</bdi></>}
                    status={row.evidence ? <SampleEvidenceText evidence={row.evidence} /> : undefined}
                    meta={<DateText value={row.occurredAt} withTime />}
                  />
                ))}
              </Rows>
              {(after !== null || shown.nextAfter !== null) && (
                <InlineRow>
                  {after !== null && <Button label="First rows" variant="ghost" onClick={() => setAfter(null)} />}
                  {shown.nextAfter !== null && (
                    <Button label="Next rows" variant="secondary" onClick={() => setAfter(shown.nextAfter)} />
                  )}
                </InlineRow>
              )}
            </ContentStack>
          ))}
        </PeekBlock>
      </InfoDrawer>
      {drawing && (
        <DrawDrawer
          access={access}
          engagementId={engagement.id}
          population={population}
          isOpen={drawing}
          onClose={() => setDrawing(false)}
          onAuthFailure={onAuthFailure}
          onDrawn={() => {
            setDrawing(false);
            toast.done("Samples recorded");
            void queryClient.invalidateQueries({ queryKey: auditEngagementKeys.population(access, engagement.id, population.id) });
            onChanged();
          }}
        />
      )}
    </>
  );
}

/**
 * Populations of a period engagement and the samples the audit team draws from them. The operator
 * generates and shares; only the audit team draws. Every population says whether it is complete.
 */
export default function EngagementPopulations({ access, engagement, controls, locked, onAuthFailure }: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  controls: readonly { controlId: string; title: string }[];
  locked: boolean;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const listKey = auditEngagementKeys.populations(access, engagement.id);
  const list = useQuery({
    queryKey: listKey,
    queryFn: ({ signal }) => listPopulations(engagement.id, withRequestTimeout(signal)),
  });
  const [generating, setGenerating] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const operator = access.role === "operator";
  const populations = list.data?.populations ?? [];
  const sources = list.data?.sources ?? [];
  const open = populations.find((population) => population.id === openId);
  const refresh = () => void queryClient.invalidateQueries({ queryKey: listKey });

  return (
    <Region
      title="Populations and samples"
      headingId="engagement-populations-heading"
      level={2}
      description={operator
        ? "Complete lists of items in the audit period. Share one with the audit team and they draw their own samples from it."
        : "Complete lists of items in the audit period, shared by the organization. Draw your samples from them."}
      actions={operator && !locked && sources.length > 0
        ? <Button label="Generate population" variant="secondary" onClick={() => setGenerating(true)} />
        : undefined}
    >
      {list.isPending && <RegionSkeleton label="Loading populations" rows={3} />}
      {list.isError && (
        <PageFailure kind="load" title="Populations could not be loaded" onRetry={() => void list.refetch()} />
      )}
      {list.data && (populations.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={operator ? "No populations yet" : "No populations shared yet"}
          description={operator
            ? (sources.some((source) => source.kind === "github_merged_pull_requests")
              ? "Generate the list an auditor samples from, such as every pull request merged in the period."
              : "Generate the list an auditor samples from, such as everyone who joined in the period.")
            : "The organization has not shared a population with you yet."}
        />
      ) : (
        <Rows aria-label="Populations">
          {populations.map((population) => (
            <ListRow
              key={population.id}
              title={populationTitle(population)}
              status={<CompletenessDetail population={population} />}
              meta={(
                <InlineFacts items={[
                  plural(population.rowCount, "row"),
                  <SampleFacts population={population} />,
                  population.controlTitle ?? undefined,
                  operator ? (population.releasedAt ? "Shared" : "Not shared") : undefined,
                  population.latest ? undefined : `Version ${population.version}, superseded`,
                ]} />
              )}
              onActivate={() => setOpenId(population.id)}
              activateLabel={`Open ${populationTitle(population)}`}
              isCurrent={population.id === openId}
            />
          ))}
        </Rows>
      ))}
      {open && (
        <PopulationPanel
          access={access}
          engagement={engagement}
          population={open}
          canRelease={operator && !locked}
          onClose={() => setOpenId(null)}
          onChanged={refresh}
          onAuthFailure={onAuthFailure}
        />
      )}
      {generating && (
        <GenerateDrawer
          access={access}
          engagement={engagement}
          sources={sources}
          controls={controls}
          isOpen={generating}
          onClose={() => setGenerating(false)}
          onAuthFailure={onAuthFailure}
          onGenerated={(population) => {
            setGenerating(false);
            toast.done("Population generated");
            refresh();
            setOpenId(population.id);
          }}
        />
      )}
    </Region>
  );
}
