import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { evidenceHref } from "../overview-workflow/workflowState";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, Facts, InlineRow, Rows, TightStack } from "../ui/layout";
import { Person } from "../ui/Person";
import { ExceptionStateText } from "../ui/status/ExceptionStateText";
import { WrittenText } from "../ui/WrittenText";
import { NO_INDEPENDENT_APPROVER } from "./approvalMark";
import { exceptionReasons, loadCoveredRuns, type CoveredRun, type CoveringException } from "./transport";

/**
 * A failed run that an approved exception of an earlier run covered when it arrived. `linked` offers
 * the check the exception was decided on, which an engagement's auditor cannot open.
 */
export function CoveredBy({ covering, linked = true }: { covering: CoveringException; linked?: boolean }) {
  const headingId = useId();
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <Text type="label" id={headingId}>Covered by an exception</Text>
      <Text as="p">
        {covering.state === "approved"
          ? <>Failed, covered by an exception until <DateText value={covering.expiresAt} withTime />.</>
          : <>Failed, covered by an exception when it ran. That exception is no longer in force.</>}
      </Text>
      <Facts placement="page">
        <MetadataListItem label="Exception">
          <ExceptionStateText state={covering.state} expiresAt={covering.expiresAt} />
        </MetadataListItem>
        <MetadataListItem label="Owner"><Person person={covering.owner} /></MetadataListItem>
        <MetadataListItem label="Expires"><DateText value={covering.expiresAt} withTime /></MetadataListItem>
      </Facts>
      {covering.singleOperator && <Text as="p" type="supporting">{NO_INDEPENDENT_APPROVER}</Text>}
      {covering.reasonCode && (
        <TightStack>
          <Text type="label">Reason</Text>
          <Text as="p">{exceptionReasons[covering.reasonCode].label}</Text>
        </TightStack>
      )}
      <TightStack>
        <Text type="label">Proposal rationale</Text>
        <WrittenText><bdi>{covering.reason}</bdi></WrittenText>
      </TightStack>
      {linked && <Link href={evidenceHref(covering.checkId)} hasUnderline>Open the exception</Link>}
    </ContentStack>
  );
}

/** Later failed runs of the same rule and target that this exception covered, newest first. */
export function CoveredRuns({ checkId, exceptionId }: { checkId: string; exceptionId: string }) {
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
      <Banner status="error" role="alert" title="Could not load the runs this exception covered."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void load(null)} />} />
    );
  }
  if (runs.length === 0) return null;
  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <TightStack>
        <Heading level={3} accessibilityLevel={4} id={headingId}>Later runs it covered</Heading>
        <Text as="p" type="supporting" color="secondary">
          Each later failed run of the same rule and target, recorded when it arrived.
        </Text>
      </TightStack>
      <Rows aria-labelledby={headingId}>
        {runs.map((run) => (
          <ListItem key={run.checkId}
            label={<Link href={evidenceHref(run.checkId)} hasUnderline><DateText value={run.checkedAt} withTime /></Link>}
            description={(
              <InlineRow>
                <Text type="supporting" color="secondary">Rule version {run.ruleVersion}</Text>
                <Identifier value={run.evidenceRevisionDigest} label="run fingerprint" />
              </InlineRow>
            )} />
        ))}
      </Rows>
      {next && (
        <Actions>
          <Button label="Show older runs" variant="secondary" isLoading={loading} onClick={() => void load(next)} />
        </Actions>
      )}
    </ContentStack>
  );
}
