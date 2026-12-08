import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DividerRows, Region, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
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
    <Region title={`Changes from revision ${from} to revision ${to}`} headingId={headingId}>
      {failed && (
        <Banner status="error" role="alert" title="Could not load the comparison."
          endContent={<Button label="Retry" variant="secondary" onClick={() => setAttempt((count) => count + 1)} />} />
      )}
      {!changes && !failed && <RegionSkeleton label="Loading comparison" rows={2} />}
      {changes && (
        <DividerRows as="ol" aria-label={`Changes from revision ${from} to revision ${to}`}>
          {changes.map((change, index) => (
            <TightStack key={index}>
              <Text as="span" type="supporting" weight="semibold" color={change.kind === "unchanged" ? "secondary" : "primary"}>
                <Text
                  as="span"
                  type="supporting"
                  weight="semibold"
                  color={change.kind === "unchanged" ? "secondary" : "primary"}
                  aria-hidden="true"
                >
                  {changeLabels[change.kind].mark}
                </Text>{" "}
                {changeLabels[change.kind].label}
              </Text>
              <WrittenText
                as="p"
                dir="auto"
                color={change.kind === "removed" ? "secondary" : "primary"}
                hasStrikethrough={change.kind === "removed"}
              >
                {change.text.replace(edgeNewlines, "")}
              </WrittenText>
            </TightStack>
          ))}
        </DividerRows>
      )}
    </Region>
  );
}
