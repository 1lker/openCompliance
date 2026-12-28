import { translate, inlineCount } from "../i18n/auditEngagements";
import { formatCount, formatDateTime } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { readSampledNewHire } from "../people-register/newHiresTransport";
import { readSampledOffboarding } from "../people-register/offboardingTransport";
import { isAuthError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { useActionToast } from "../ui/feedback";
import { ActionLink, Actions, ContentStack, DividerRows, Facts, InlineFacts, InlineRow, ListRow, PageFailure, Rows, TightStack } from "../ui/layout";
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

function kindLabels(): Record<PopulationKind, string> {
  return {
    github_merged_pull_requests: translate("mergedPullRequests"),
    people_joined: translate("peopleWhoJoined"),
    people_left: translate("peopleWhoLeft"),
    policy_acknowledgements: translate("policyAcknowledgements"),
    check_exceptions: translate("checkExceptions"),
    remediation_tasks: translate("remediationTasks"),
    administrator_accounts: translate("administratorAccounts"),
  };
}

/** Kinds whose rows are dated by a day: the API sends its midnight, which is no time anything happened. */
const DAY_KINDS: readonly PopulationKind[] = ["people_joined", "people_left"];

function gapLabels(): Record<PopulationGap["state"], string> {
  return {
    incomplete: translate("collectionFailed"),
    not_collected: translate("notCollected"),
    not_connected: translate("githubNotConnected"),
    evidence_unavailable: translate("someCapturesCanNoLongerBeRead"),
  };
}

/** Kinds whose only source is the workspace's own register of that kind: the kind names it. */
function isOwnRegister(kind: PopulationKind) {
  return kind === "check_exceptions" || kind === "remediation_tasks";
}

function populationTitle(population: PopulationSummary) {
  return isOwnRegister(population.kind)
    ? kindLabels()[population.kind]
    : `${kindLabels()[population.kind]} · ${population.sourceLabel}`;
}

function sourceKey(source: PopulationSource) {
  const id = source.repositoryId ?? source.rosterId ?? source.directory;
  return id ? `${source.kind}:${id}` : source.kind;
}

function sourceLabel(source: PopulationSource) {
  if (isOwnRegister(source.kind)) return kindLabels()[source.kind];
  return source.kind === "github_merged_pull_requests"
    ? translate("pullRequestsMergedInLabel", { label: source.label })
    : source.kind === "policy_acknowledgements"
      ? translate("acknowledgementRosterOfLabel", { label: source.label })
      : source.kind === "administrator_accounts"
        ? translate("administratorAccountsInLabel", { label: source.label })
        : translate("valueFromTheLabel", { value: kindLabels()[source.kind], label: source.label });
}

function generateInput(source: PopulationSource, controlId: string | null): GenerateInput | null {
  const control = controlId ? { controlId } : {};
  if (source.kind === "github_merged_pull_requests") {
    return source.repositoryId ? { kind: source.kind, repositoryId: source.repositoryId, ...control } : null;
  }
  if (source.kind === "policy_acknowledgements") {
    return source.rosterId ? { kind: source.kind, rosterId: source.rosterId, ...control } : null;
  }
  if (source.kind === "administrator_accounts") {
    return source.directory ? { kind: source.kind, directory: source.directory, ...control } : null;
  }
  return { kind: source.kind, ...control };
}

/** An administrator list is one moment: when it was read, or that no read reached its end. */
function sourceDescription(source: PopulationSource) {
  if (source.kind !== "administrator_accounts") return undefined;
  return source.readAt
    ? translate("administratorsReadInFull", { date: formatDateTime(source.readAt) })
    : translate(source.needsRun ? "administratorsNeedRun" : "administratorsNotReadInFull");
}

/** The connection that says why its administrators were not read in full; undefined when they were. */
function unreadConnectionHref(source: PopulationSource) {
  if (source.kind !== "administrator_accounts" || source.readAt) return undefined;
  return source.directory === "okta" || source.directory === "entra" ? workspaceHref(source.directory) : undefined;
}

function CompletenessDetail({ population }: { population: PopulationSummary }) {
  const { t: auditT } = useTranslation("audit-engagements");
  const detail = population.completeness === "incomplete"
    ? translate("counts.gap", { count: population.gaps.length, value: formatCount(population.gaps.length) })
    : population.completeness === "unverified" ? auditT("cannotBeShownComplete") : undefined;
  return <PopulationCompletenessText completeness={population.completeness} detail={detail} />;
}

function SampleFacts({ population }: { population: PopulationSummary }) {
  const { t: auditT } = useTranslation("audit-engagements");
  if (population.sampleCount === 0) return <>{auditT("noSamplesYet")}</>;
  return (
    <>
      {translate("counts.sample", { count: population.sampleCount, value: formatCount(population.sampleCount) })}
      {population.outstandingSamples > 0 ? auditT("outstandingsamplesOutstanding", { outstandingSamples: formatCount(population.outstandingSamples) }) : ""}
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
  const { t: auditT } = useTranslation("audit-engagements");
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
  const missing = chosen ? undefined : auditT("chooseWhatThePopulationLists");

  async function submit() {
    setSubmitted(true);
    if (busy || !chosen) return;
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    const input = generateInput(chosen, controlId);
    if (!input) return;
    setBusy(true);
    setError("");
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
        code === "population_period_not_started" ? auditT("theAuditPeriodHasNotStartedSoThereIs")
          : code === "population_too_large" ? auditT("thisSourceHasMoreThan10000ItemsIn")
            : code === "administrators_not_read_in_full" ? auditT("noCompleteListOfAdministrators")
            : code === "engagement_completed" || code === "engagement_revoked"
              ? auditT("populationsCannotBeGeneratedAfterTheEngagementIsCompleted")
              : auditT("thePopulationCouldNotBeGeneratedTryAgain"),
      );
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={auditT("generatePopulation")}
      subtitle={engagement.title}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("generatePopulation")}
      isSubmitting={busy}
      isDirty={source !== "" || controlId !== null}
      error={error || undefined}
    >
      <Text as="p" color="secondary">{auditT("thePopulationListsEveryItemOfOneKindIn")}</Text>
      <RadioList label={auditT("whatItLists")} value={source} isDisabled={busy} isRequired
        onChange={(value) => { setSource(value); setError(""); }}
        status={submitted && missing ? { type: "error", message: missing } : undefined}>
        {sources.map((item) => (
          <RadioListItem key={sourceKey(item)} value={sourceKey(item)} label={sourceLabel(item)}
            description={sourceDescription(item)} align="first-line"
            isDisabled={item.kind === "administrator_accounts" && !item.readAt} />
        ))}
      </RadioList>
      {sources.some(unreadConnectionHref) && (
        <Actions isFlush>
          {sources.map((item) => {
            const href = unreadConnectionHref(item);
            return href && <ActionLink key={sourceKey(item)} href={href} label={auditT("openDirectoryConnection", { name: item.label })} />;
          })}
        </Actions>
      )}
      {controls.length > 0 && (
        <Selector
          label={auditT("controlItTests")}
          labelTooltip={auditT("optionalNameAControlOfThisEngagementSoThe")}
          placeholder={auditT("noControl")}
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
  const { t: auditT } = useTranslation("audit-engagements");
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
  const missing: { field: "size" | "seed" | "rows"; message: string } | undefined = method === "random"
    ? (!size || size < 1 ? { field: "size", message: auditT("enterHowManyRowsToDraw") }
      : size > left ? { field: "size", message: auditT("onlyQuantityLeftToSample", { quantity: translate("counts.row", { count: left, value: formatCount(left) }) }) }
        : !seedValid ? { field: "seed", message: auditT("useLettersDigitsOrInTheSeedUpTo") } : undefined)
    : (picked.length === 0 ? { field: "rows", message: auditT("enterTheRowNumbersToSample") }
      : picked.some((value) => !Number.isInteger(value) || value < 1 || value > population.rowCount)
        ? { field: "rows", message: auditT("useRowNumbersFrom1ToRowCount", { rowCount: formatCount(population.rowCount) }) }
        : new Set(picked).size !== picked.length ? { field: "rows", message: auditT("nameEachRowOnce") } : undefined);
  const statusOf = (field: "size" | "seed" | "rows") =>
    (submitted && missing?.field === field ? { type: "error" as const, message: missing.message } : undefined);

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
        ? auditT("someOfTheseRowsAreAlreadySampledOrFewer")
        : auditT("theSamplesCouldNotBeRecordedTryAgain"));
    } finally {
      if (!current.signal.aborted) setBusy(false);
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={auditT("drawSamples")}
      subtitle={populationTitle(population)}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={auditT("recordSamples")}
      isSubmitting={busy}
      isDirty={size !== undefined || seed !== "" || rows !== ""}
      error={error || undefined}
    >
      <Text as="p" color="secondary">
        {auditT("rowsLeft", { count: left, remaining: formatCount(left), total: formatCount(population.rowCount) })}</Text>
      <RadioList label={auditT("how")} value={method} isDisabled={busy}
        onChange={(value) => { setMethod(value === "manual" ? "manual" : "random"); setError(""); }}>
        <RadioListItem value="random" label={auditT("randomDraw")}
          description={auditT("recordedWithItsSeedSoAnyoneWithThePopulation")} />
        <RadioListItem value="manual" label={auditT("pickRows")} description={auditT("nameTheRowsByTheirNumber")} />
      </RadioList>
      {method === "random" ? (
        <>
          <NumberInput label={auditT("rowsToDraw")} status={statusOf("size")} value={size} isIntegerOnly isRequired isDisabled={busy}
            onChange={(value) => setSize(value ?? undefined)} />
          <TextInput label={auditT("seed")} status={statusOf("seed")} value={seed} isOptional isDisabled={busy}
            labelTooltip={auditT("leaveBlankForARandomSeedEachRowIs")}
            onChange={setSeed} />
        </>
      ) : (
        <TextInput label={auditT("rowNumbers")} status={statusOf("rows")} value={rows} isRequired isDisabled={busy}
          labelTooltip={auditT("separateWithCommasForExample417230")}
          onChange={setRows} />
      )}
    </FormDrawer>
  );
}

const LeaverPeek = lazy(() => import("../people-register/LeaverPeek"));
const NewHirePeek = lazy(() => import("../people-register/NewHirePeek"));

/**
 * The offboarding record that answers a sampled leaver, read through the engagement: every system the leaver's access
 * was removed from and what proves it. Nothing can be confirmed or withdrawn from here.
 */
function SampledOffboarding({ access, engagementId, populationId, ordinal, onClose, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  populationId: string;
  ordinal: number;
  onClose: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const record = useQuery({
    queryKey: [...auditEngagementKeys.population(access, engagementId, populationId), "offboarding", ordinal],
    queryFn: ({ signal }) => readSampledOffboarding(access, engagementId, populationId, ordinal, withRequestTimeout(signal)),
  });
  return (
    <Suspense fallback={null}>
      <LeaverPeek
        access={access}
        record={record.data}
        removalDays={undefined}
        checklistConfigured={false}
        loading={record.isPending}
        onClose={onClose}
        hasNavigation={false}
        onScopeError={(failure) => { if (isAuthError(failure)) onAuthFailure(failure); }}
        readOnly
      />
    </Suspense>
  );
}

/**
 * The onboarding checklist that answers a sampled new hire, read through the engagement: each
 * step with the day it was done and what proves it. Nothing can be confirmed or withdrawn from here.
 */
function SampledNewHire({ access, engagementId, populationId, ordinal, onClose, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  populationId: string;
  ordinal: number;
  onClose: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const record = useQuery({
    queryKey: [...auditEngagementKeys.population(access, engagementId, populationId), "new-hire", ordinal],
    queryFn: ({ signal }) => readSampledNewHire(access, engagementId, populationId, ordinal, withRequestTimeout(signal)),
  });
  return (
    <Suspense fallback={null}>
      <NewHirePeek
        access={access}
        record={record.data}
        loading={record.isPending}
        onRetry={record.isError ? () => void record.refetch() : undefined}
        onClose={onClose}
        hasNavigation={false}
        onScopeError={(failure) => { if (isAuthError(failure)) onAuthFailure(failure); }}
        readOnly
      />
    </Suspense>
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
  const { t: auditT } = useTranslation("audit-engagements");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [drawing, setDrawing] = useState(false);
  const [releasing, setReleasing] = useState(false);
  const [after, setAfter] = useState<number | null>(null);
  // The sampled leaver whose offboarding record is open over this panel.
  const [offboarding, setOffboarding] = useState<number | null>(null);
  // The sampled new hire whose checklist is open over this panel.
  const [newHire, setNewHire] = useState<number | null>(null);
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
      toast.done(auditT("populationSharedWithTheAuditTeam"));
      onChanged();
    } catch (failure: unknown) {
      if (isAuthError(failure)) onAuthFailure(failure);
      else toast.failed(auditT("thePopulationCouldNotBeSharedTryAgain"));
    } finally {
      setReleasing(false);
    }
  }

  const shown = detail.data;
  return (
    <>
      <InfoDrawer
        title={populationTitle(population)}
        subtitle={auditT("versionVersionValue", { version: inlineCount(population.version), value: population.latest ? "" : translate("newerVersionSuffix") })}
        isOpen={offboarding === null && newHire === null}
        onClose={onClose}
        isBusy={releasing}
        footer={(
          <>
            <Button label={auditT("downloadCSV")} variant="secondary" href={populationExportHref(engagement.id, population.id)} />
            {canRelease && population.releasedAt === null && (
              <Button label={auditT("shareWithAuditTeam")} variant="primary" isLoading={releasing} onClick={() => void release()} />
            )}
            {canDraw && <Button label={auditT("drawSamples")} variant="primary" onClick={() => setDrawing(true)} />}
          </>
        )}
      >
        <PeekBlock>
          <Facts
            placement="peek"
            items={[
              { label: auditT("completeness"), value: <CompletenessDetail population={population} /> },
              { label: auditT("period"), value: <><DateText value={population.periodFrom} withTime /> {auditT("to")} <DateText value={population.periodUntil} withTime /></> },
              { label: auditT("rows"), value: formatCount(population.rowCount) },
              { label: auditT("samples"), value: <SampleFacts population={population} /> },
              { label: auditT("control"), value: population.controlTitle ?? undefined },
              { label: auditT("generated"), value: <InlineFacts items={[<Person person={population.generatedBy} inline />, <DateText value={population.generatedAt} withTime />]} /> },
              { label: auditT("sharedWithAuditTeam"), value: population.releasedAt ? <DateText value={population.releasedAt} withTime /> : auditT("notShared") },
              { label: auditT("digest"), value: <Identifier value={population.digest} label={auditT("populationDigest")} /> },
            ]}
          />
        </PeekBlock>
        <PeekBlock title={auditT("panelSections.rule")}>
          <Text as="p" color="secondary">{population.rule}</Text>
          {reviewer && population.rowCount === population.sampleCount && (
            <Text as="p" color="secondary">
              {population.rowCount === 0
                ? auditT("nothingToSampleNoItemsFallInThePeriod")
                : auditT("everyRowIsSampledNothingIsLeftToDraw")}
            </Text>
          )}
        </PeekBlock>
        {population.gaps.length > 0 && (
          <PeekBlock title={auditT("gaps")}>
            <DividerRows kind="log" aria-label={auditT("gapsInThePopulation")}>
              {population.gaps.map((gap) => (
                <InlineRow key={`${gap.from}:${gap.state}`}>
                  <Text>{gapLabels()[gap.state]}</Text>
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    <DateText value={gap.from} withTime /> {auditT("to")} <DateText value={gap.until} withTime />
                  </Text>
                </InlineRow>
              ))}
            </DividerRows>
          </PeekBlock>
        )}
        {shown && shown.draws.length > 0 && (
          <PeekBlock title={auditT("draws")}>
            <DividerRows kind="log" aria-label={auditT("sampleDraws")}>
              {shown.draws.map((draw) => (
                <TightStack key={draw.id}>
                  <InlineFacts items={[
                    draw.method === "random" ? auditT("randomDrawOfSize", { size: inlineCount(draw.size) }) : auditT("quantityPicked", { quantity: translate("counts.row", { count: draw.size, value: formatCount(draw.size) }) }),
                    <Person person={draw.drawnBy} inline />,
                    <DateText value={draw.drawnAt} withTime />,
                  ]} />
                  {draw.seed && (
                    <InlineRow>
                      <Text type="supporting" color="secondary">{auditT("seed")}</Text>
                      <Identifier value={draw.seed} label={auditT("seedLabel")} isWhole />
                      <Text type="supporting" color="secondary">{draw.algorithm}</Text>
                    </InlineRow>
                  )}
                </TightStack>
              ))}
            </DividerRows>
          </PeekBlock>
        )}
        <PeekBlock title={auditT("rows")}>
          {detail.isError && (
            <PageFailure kind="load" title={auditT("theRowsCouldNotBeLoaded")} onRetry={() => void detail.refetch()} />
          )}
          {!shown && !detail.isError && <RegionSkeleton label={auditT("loadingRows")} rows={4} />}
          {shown && (shown.rows.length === 0 ? (
            <Text color="secondary">{auditT("noItemsInThePeriod")}</Text>
          ) : (
            <ContentStack>
              <Rows kind="log" aria-label={auditT("populationRows")} listStyle="none">
                {shown.rows.map((row) => (
                  <ListRow
                    key={row.ordinal}
                    title={<><Text hasTabularNumbers color="secondary">{row.ordinal}.</Text> <bdi>{row.label}</bdi></>}
                    status={row.evidence ? <SampleEvidenceText evidence={row.evidence} /> : undefined}
                    wrapMeta={row.newHireGap !== undefined}
                    meta={<InlineFacts items={[
                      row.requestNumber !== null && auditT("requestNumber", { number: row.requestNumber }),
                      DAY_KINDS.includes(population.kind)
                        ? <DateText key="occurred" value={row.occurredAt.slice(0, 10)} />
                        : <DateText key="occurred" value={row.occurredAt} withTime />,
                      row.newHireGap && auditT(`newHireGap.${row.newHireGap}`),
                    ]} />}
                    {...(row.offboardingRecord
                      ? { onActivate: () => setOffboarding(row.ordinal), activateHint: auditT("opensOffboardingRecord") }
                      : row.newHireRecord
                        ? { onActivate: () => setNewHire(row.ordinal), activateHint: auditT("opensOnboardingChecklist") }
                        : {})}
                  />
                ))}
              </Rows>
              {(after !== null || shown.nextAfter !== null) && (
                <InlineRow>
                  {after !== null && <Button label={auditT("firstRows")} variant="ghost" onClick={() => setAfter(null)} />}
                  {shown.nextAfter !== null && (
                    <Button label={auditT("nextRows")} variant="secondary" onClick={() => setAfter(shown.nextAfter)} />
                  )}
                </InlineRow>
              )}
            </ContentStack>
          ))}
        </PeekBlock>
      </InfoDrawer>
      {offboarding !== null && (
        <SampledOffboarding
          access={access}
          engagementId={engagement.id}
          populationId={population.id}
          ordinal={offboarding}
          onClose={() => setOffboarding(null)}
          onAuthFailure={onAuthFailure}
        />
      )}
      {newHire !== null && (
        <SampledNewHire
          access={access}
          engagementId={engagement.id}
          populationId={population.id}
          ordinal={newHire}
          onClose={() => setNewHire(null)}
          onAuthFailure={onAuthFailure}
        />
      )}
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
            toast.done(auditT("samplesRecorded"));
            void queryClient.invalidateQueries({ queryKey: auditEngagementKeys.population(access, engagement.id, population.id) });
            // The draw opened an evidence request for each sample whose evidence is not held.
            void queryClient.invalidateQueries({ queryKey: auditEngagementKeys.requests(access, engagement.id), exact: true });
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
  const { t: auditT } = useTranslation("audit-engagements");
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
      title={auditT("populationsAndSamples")}
      headingId="engagement-populations-heading"
      level={2}
      description={operator
        ? auditT("completeListsOfItemsInTheAuditPeriodShare")
        : auditT("completeListsOfItemsInTheAuditPeriodShared")}
      actions={operator && !locked && sources.length > 0
        ? <Button label={auditT("generatePopulation")} variant="secondary" onClick={() => setGenerating(true)} />
        : undefined}
    >
      {list.isPending && <RegionSkeleton label={auditT("loadingPopulations")} rows={3} />}
      {list.isError && (
        <PageFailure kind="load" title={auditT("populationsCouldNotBeLoaded")} onRetry={() => void list.refetch()} />
      )}
      {list.data && (populations.length === 0 ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title={operator ? auditT("noPopulationsYet") : auditT("noPopulationsSharedYet")}
          description={operator
            ? (sources.some((source) => source.kind === "github_merged_pull_requests")
              ? auditT("generateTheListAnAuditorSamplesFromSuchAs")
              : auditT("generateTheListAnAuditorSamplesFromSuchAs2"))
            : auditT("theOrganizationHasNotSharedAPopulationWithYou")}
        />
      ) : (
        <Rows aria-label={auditT("populations")}>
          {populations.map((population) => (
            <ListRow
              key={population.id}
              title={populationTitle(population)}
              status={<CompletenessDetail population={population} />}
              meta={(
                <InlineFacts items={[
                  translate("counts.row", { count: population.rowCount, value: formatCount(population.rowCount) }),
                  <SampleFacts population={population} />,
                  population.controlTitle ?? undefined,
                  operator ? (population.releasedAt ? auditT("shared") : auditT("notShared")) : undefined,
                  population.latest ? undefined : auditT("versionVersionSuperseded", { version: inlineCount(population.version) }),
                ]} />
              )}
              onActivate={() => setOpenId(population.id)}
              activateLabel={auditT("openValue", { value: populationTitle(population) })}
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
            toast.done(auditT("populationGenerated"));
            refresh();
            setOpenId(population.id);
          }}
        />
      )}
    </Region>
  );
}
