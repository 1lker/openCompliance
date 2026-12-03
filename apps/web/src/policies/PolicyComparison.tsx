import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { comparePolicyRevisions, type PolicyComparison as Comparison } from "./transport";

type Changes = Comparison["changes"];
const changeLabels: Record<Changes[number]["kind"], { label: string; mark: string }> = {
  added: { label: "Added", mark: "+" },
  removed: { label: "Removed", mark: "−" },
  unchanged: { label: "Unchanged", mark: "=" },
};

const edgeNewlines = /^\n+|\n+$/g;

export default function PolicyComparison({ access, policyId, from, to, onScopeError }: {
  access: WorkspaceAccess; policyId: string; from: number; to: number; onScopeError: (failure: unknown) => boolean;
}) {
  const headingId = useId();
  const [changes, setChanges] = useState<Changes>();
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setFailed(false);
    comparePolicyRevisions(access, policyId, from, to, controller.signal).then(setChanges, (failure: unknown) => {
      if (!controller.signal.aborted && !onScopeError(failure)) setFailed(true);
    });
    return () => controller.abort();
  }, [access, policyId, from, to, onScopeError, attempt]);

  return (
    <VStack as="section" aria-labelledby={headingId} gap={2}>
      <Heading level={3} id={headingId}>Changes from revision {from} to revision {to}</Heading>
      {failed && (
        <Banner status="error" role="alert" title="Could not load the comparison."
          endContent={<Button label="Retry comparison" variant="secondary" onClick={() => setAttempt((count) => count + 1)} />} />
      )}
      {!changes && !failed && <Skeleton height="6rem" />}
      {changes && (
        <VStack as="ol" gap={2} className="policy-comparison" aria-label={`Changes from revision ${from} to revision ${to}`}>
          {changes.map((change, index) => (
            <li key={index} className={`policy-comparison-${change.kind}`}>
              <HStack as="span" gap={1} vAlign="center" className="policy-comparison-label">
                <span aria-hidden="true" className="policy-comparison-mark">{changeLabels[change.kind].mark}</span>
                <Text as="span" type="supporting" weight="semibold">{changeLabels[change.kind].label}</Text>
              </HStack>
              <Text as="p" dir="auto" className="policy-text policy-comparison-text">{change.text.replace(edgeNewlines, "")}</Text>
            </li>
          ))}
        </VStack>
      )}
    </VStack>
  );
}
