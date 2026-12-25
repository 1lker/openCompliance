import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { DividerRows, PageFailure, Region, TightStack } from "../ui/layout";
import { withShortPictures } from "../ui/forms/pictureAddress";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";
import { nativeLanguageName } from "./secondText";
import { comparePolicyRevisions, type PolicyComparison as Comparison, type PolicyRevision } from "./transport";

type Changes = Comparison["changes"];
const changeLabels: Record<Changes[number]["kind"], { label: string; mark: string }> = {
  added: { get label() { return translate("policies.added"); }, mark: "+" },
  removed: { get label() { return translate("policies.removed"); }, mark: "−" },
  unchanged: { get label() { return translate("policies.unchanged"); }, mark: "=" },
};

const edgeNewlines = /^\n+|\n+$/g;

export default function PolicyComparison({ access, policyId, from, to, secondText, onScopeError }: {
  access: WorkspaceAccess; policyId: string; from: number; to: number;
  /** The second text of either revision, whose languages name the two comparisons. */
  secondText?: PolicyRevision["secondText"]; onScopeError: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const headingId = useId();
  const [changes, setChanges] = useState<Awaited<ReturnType<typeof comparePolicyRevisions>>>();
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
    <Region title={t("policies.comparison", { from: formatInlineCount(from), to: formatInlineCount(to) })} headingId={headingId}>
      {failed && (
        <PageFailure
          kind="load"
          title={t("policies.couldNotLoadTheComparison")}
          onRetry={() => setAttempt((count) => count + 1)}
        />
      )}
      {!changes && !failed && <RegionSkeleton label={t("policies.loadingComparison")} rows={2} />}
      {changes && secondText && changes.secondTextChanges ? (
        <>
          <Heading level={3}>{nativeLanguageName(secondText.firstLanguage)}</Heading>
          <TextChanges changes={changes.changes} label={nativeLanguageName(secondText.firstLanguage)} />
          <Heading level={3}>{nativeLanguageName(secondText.language)}</Heading>
          <TextChanges changes={changes.secondTextChanges} label={nativeLanguageName(secondText.language)} />
        </>
      ) : changes && (
        <TextChanges changes={changes.changes} label={t("policies.comparison", { from: formatInlineCount(from), to: formatInlineCount(to) })} />
      )}
    </Region>
  );
}

/** Line changes between two policy texts, in order, with removed lines struck through. */
export function TextChanges({ changes, label }: { changes: Changes; label: string }) {
  return (
    <DividerRows as="ol" aria-label={label}>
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
            {withShortPictures(change.text.replace(edgeNewlines, ""))}
          </WrittenText>
        </TightStack>
      ))}
    </DividerRows>
  );
}
