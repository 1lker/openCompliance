import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { comparePolicyRevisions, type PolicyComparison as Comparison } from "./transport";

type Changes = Comparison["changes"];
const changeLabels: Record<Changes[number]["kind"], string> = { added: "Added", removed: "Removed", unchanged: "Unchanged" };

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
              <Text type="supporting" weight="semibold">{changeLabels[change.kind]}</Text>
              <Text as="p" dir="auto" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
                {change.kind === "removed" ? <del>{change.text}</del> : change.kind === "added" ? <ins>{change.text}</ins> : change.text}
              </Text>
            </li>
          ))}
        </VStack>
      )}
    </VStack>
  );
}
