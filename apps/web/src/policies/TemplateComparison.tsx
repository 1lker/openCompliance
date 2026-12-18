import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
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
  const { t } = useTranslation("policies-risks-checks");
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
      isDescriptionShown
      title={t("policies.templateAvailable", { value: formatInlineCount(template.latestVersion) })}
      headingId={headingId}
      description={t("policies.templateChanged", { title: template.title ?? t("policies.theTemplate"), version: formatInlineCount(template.version) })}
      actions={(
        <Button
          label={isOpen ? t("policies.hideComparison") : t("policies.compareWithThisPolicy")}
          variant="secondary"
          aria-expanded={isOpen}
          onClick={() => setIsOpen((open) => !open)}
        />
      )}
    >
      {isOpen && failed && (
        <PageFailure kind="load" title={t("policies.couldNotLoadTheComparison")} onRetry={() => setAttempt((count) => count + 1)} />
      )}
      {isOpen && !changes && !failed && <RegionSkeleton label={t("policies.loadingComparison")} rows={2} />}
      {isOpen && changes && <TextChanges changes={changes} label={t("policies.templateComparison", { value: formatInlineCount(template.latestVersion) })} />}
    </Region>
  );
}
