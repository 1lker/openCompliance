import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { evidenceHref } from "../overview-workflow/workflowState";
import { DateText } from "../ui/DateText";
import { truncateMiddle } from "../ui/truncate";
import { Actions, ContentStack, Facts, InlineRow, ListRow, MachineText, PageFailure, Rows, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { ExceptionStateText } from "../ui/status/ExceptionStateText";
import { WrittenText } from "../ui/WrittenText";
import {
  exceptionReasons, loadCoveredRuns, type CoveredRun, type CoveringException, type FailingResource,
  type PartlyAccepted as PartlyAcceptedData,
} from "./transport";
import { ActionLink } from "../ui/layout/ActionLink";

/**
 * A failed run that an approved exception of an earlier run covered when it arrived. `linked` offers
 * the check the exception was decided on, which an engagement's auditor cannot open.
 */
export function CoveredBy({ covering, linked = true }: { covering: CoveringException; linked?: boolean }) {
  const { t } = useTranslation("policies-risks-checks");
  const headingId = useId();
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>{t("exceptions.covered")}</Text>
      <Text as="p">
        {covering.state === "approved"
          ? <Trans ns="policies-risks-checks" i18nKey="exceptions.coveredUntil" components={{ date: <DateText value={covering.expiresAt} withTime /> }} />
          : t("exceptions.previouslyCovered")}
      </Text>
      <Facts placement="page">
        <MetadataListItem label={t("exceptions.exception")}>
          <ExceptionStateText state={covering.state} expiresAt={covering.expiresAt} />
        </MetadataListItem>
        <MetadataListItem label={t("exceptions.owner")}><Person person={covering.owner} /></MetadataListItem>
        <MetadataListItem label={t("exceptions.expires")}><DateText value={covering.expiresAt} withTime /></MetadataListItem>
      </Facts>
      {covering.singleOperator && <Text as="p" color="secondary">{t("exceptions.noIndependentApprover")}</Text>}
      {covering.reasonCode && (
        <TightStack>
          <Text type="label">{t("exceptions.reason")}</Text>
          <Text as="p">{exceptionReasons[covering.reasonCode].label}</Text>
        </TightStack>
      )}
      <TightStack>
        <Text type="label">{t("exceptions.proposalRationale")}</Text>
        <WrittenText><bdi>{covering.reason}</bdi></WrittenText>
      </TightStack>
      {linked && <ActionLink isFlush href={evidenceHref(covering.checkId)} label={t("exceptions.openException")} />}
    </ContentStack>
  );
}

/** The names of failing resources, one after another. */
export function ResourceNames({ resources }: { resources: readonly FailingResource[] }) {
  return (
    <TightStack>
      {resources.map((resource) => <Text key={resource.id}><bdi>{resource.name}</bdi></Text>)}
    </TightStack>
  );
}

/**
 * A failed run that an approved exception of an earlier run accepts in part: it names the resources it accepts, and
 * this run also failed on others, so the run still fails.
 */
export function PartlyAccepted({ partly, failing }: { partly: PartlyAcceptedData; failing: readonly FailingResource[] }) {
  const { t } = useTranslation("policies-risks-checks");
  const headingId = useId();
  const accepted = new Set(partly.accepted.map((resource) => resource.id));
  const stillFailing = failing.filter((resource) => !accepted.has(resource.id));
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>{t("exceptions.partlyAccepted")}</Text>
      <Facts placement="page">
        <MetadataListItem label={t("exceptions.accepts")}><ResourceNames resources={partly.accepted} /></MetadataListItem>
        {stillFailing.length > 0 && (
          <MetadataListItem label={t("exceptions.stillFailing")}><ResourceNames resources={stillFailing} /></MetadataListItem>
        )}
        <MetadataListItem label={t("exceptions.expires")}><DateText value={partly.expiresAt} withTime /></MetadataListItem>
      </Facts>
      <ActionLink isFlush href={evidenceHref(partly.checkId)} label={t("exceptions.openException")} />
    </ContentStack>
  );
}

/** Later failed runs of the same rule and target that this exception covered, newest first. */
export function CoveredRuns({ checkId, exceptionId }: { checkId: string; exceptionId: string }) {
  const { t } = useTranslation("policies-risks-checks");
  const headingId = useId();
  const [runs, setRuns] = useState<CoveredRun[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const [loading, setLoading] = useState(false);
  const lifetime = useRef<AbortController | null>(null);

  const load = useCallback(async (before: string | null) => {
    lifetime.current?.abort();
    const controller = new AbortController();
    lifetime.current = controller;
    setLoading(true);
    setFailed(false);
    try {
      const page = await loadCoveredRuns(checkId, exceptionId, before, controller.signal);
      if (controller.signal.aborted) return;
      setRuns((current) => (before ? [...current, ...page.runs] : page.runs));
      setNext(page.nextBefore);
    } catch {
      if (!controller.signal.aborted) setFailed(true);
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [checkId, exceptionId]);

  useEffect(() => {
    void load(null);
    return () => lifetime.current?.abort();
  }, [load]);

  if (failed) {
    return (
      <PageFailure
        kind="load"
        title={t("exceptions.loadRunsFailed")}
        onRetry={() => void load(null)}
      />
    );
  }
  if (runs.length === 0) return null;
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <TightStack>
        <Text type="label" id={headingId}>{t("exceptions.laterRuns")}</Text>
        <Text as="p" color="secondary">
          {t("exceptions.laterRunsHint")}
        </Text>
      </TightStack>
      <Rows aria-labelledby={headingId}>
        {runs.map((run) => (
          <ListRow
            key={run.checkId}
            href={evidenceHref(run.checkId)}
            title={<Text weight="semibold" hasTabularNumbers><DateText value={run.checkedAt} withTime /></Text>}
            body={(
              <InlineRow>
                <Text type="supporting" color="secondary">{t("exceptions.version", { version: run.ruleVersion })}</Text>
                <MachineText type="supporting" color="secondary" title={run.evidenceRevisionDigest}>
                  {truncateMiddle(run.evidenceRevisionDigest)}
                </MachineText>
              </InlineRow>
            )}
          />
        ))}
      </Rows>
      {next && (
        <Actions stretchBelow="narrow">
          <Button label={t("exceptions.olderRuns")} variant="secondary" isLoading={loading} onClick={() => void load(next)} />
        </Actions>
      )}
    </ContentStack>
  );
}
