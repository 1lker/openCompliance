import { Button } from "@astryxdesign/core/Button";
import { useEffect, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { PageFailure, Region } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { TextChanges } from "./PolicyComparison";
import { comparePolicyWithTemplate, type PolicyComparison, type PolicyTemplateOrigin } from "./transport";

/**
 * A newer text of the starter template the policy came from. The comparison loads only when asked for and never changes
 * the policy: the owner copies what they want into a new draft revision.
 */
export default function TemplateComparison({ access, policyId, template, onScopeError }: {
  access: WorkspaceAccess;
  policyId: string;
  template: PolicyTemplateOrigin & { latestVersion: number };
  onScopeError: (failure: unknown) => boolean;
}) {
  const headingId = useId();
  const [isOpen, setIsOpen] = useState(false);
  const [changes, setChanges] = useState<PolicyComparison["changes"]>();
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    setFailed(false);
    comparePolicyWithTemplate(access, policyId, controller.signal).then(({ changes: loaded }) => setChanges(loaded), (failure: unknown) => {
      if (!controller.signal.aborted && !onScopeError(failure)) setFailed(true);
    });
    return () => controller.abort();
  }, [access, policyId, onScopeError, attempt, isOpen]);

  return (
    <Region
      title={`Template version ${template.latestVersion} available`}
      headingId={headingId}
      description={`${template.title ?? "The template"} has changed since this policy was started from version ${template.version}. `
        + "Nothing changes in the policy until you add the parts you want to a new draft revision."}
      actions={(
        <Button
          label={isOpen ? "Hide comparison" : "Compare with this policy"}
          variant="secondary"
          aria-expanded={isOpen}
          onClick={() => setIsOpen((open) => !open)}
        />
      )}
    >
      {isOpen && failed && (
        <PageFailure kind="load" title="Could not load the comparison." onRetry={() => setAttempt((count) => count + 1)} />
      )}
      {isOpen && !changes && !failed && <RegionSkeleton label="Loading comparison" rows={2} />}
      {isOpen && changes && <TextChanges changes={changes} label={`Changes from this policy to template version ${template.latestVersion}`} />}
    </Region>
  );
}
