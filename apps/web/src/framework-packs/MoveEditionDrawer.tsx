import { useTranslation } from "react-i18next";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { formatCount } from "../ui/format";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { ContentStack, DividerRows, InlineFacts, PageFailure, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { formatPackEdition } from "./pack-display";
import { comparisonQuery } from "./queries";
import { moveEdition, type EditionChange, type EditionDifference, type PackKey } from "./transport";

/** The choice that leaves a requirement's controls unmapped: no requirement has an empty identifier. */
const UNMAPPED = "";

const requirementName = ({ identifier, title }: { identifier: string; title: string }) => `${identifier} ${title}`;

/** A requirement whose controls somebody has to place: the unchanged ones move by themselves. */
const needsDecision = (difference: EditionDifference) => difference.controls.length > 0 && difference.change !== "unchanged";

const controlIds = ({ controls }: EditionDifference) => controls.map((control) => control.id);

/** The controls of each earlier requirement as one text, to tell whether a decision still is about the same ones. */
const controlsByRequirement = (differences: readonly EditionDifference[]) => new Map(differences.flatMap((difference) =>
  (difference.earlier ? [[difference.earlier.identifier, controlIds(difference).join()] as const] : [])));

/**
 * Compares the framework's edition with a later one and moves the workspace to it. Controls of unchanged requirements
 * move by themselves; for every other requirement with controls a person says where they go, and nothing is chosen for
 * them. The earlier edition stays readable with its mappings.
 */
export default function MoveEditionDrawer({ access, pack, laterEdition, onClose, onMoved, onScopeFailure }: {
  access: WorkspaceAccess;
  pack: PackKey;
  laterEdition: string;
  onClose: () => void;
  onMoved: () => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const comparison = useQuery(comparisonQuery(access, pack, laterEdition));
  /** The later requirement chosen for each earlier one, by the earlier identifier. */
  const [choices, setChoices] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestId = useRef(createRequestId());
  const lifetime = useRef<AbortController | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);
  useEffect(() => {
    if (comparison.error) onScopeFailure(comparison.error);
  }, [comparison.error, onScopeFailure]);

  // Somebody else moved the workspace, or an earlier attempt here did and its answer was lost: nothing is left to compare.
  const replaced = apiErrorCode(comparison.error) === "pack_superseded";
  const differences = comparison.data?.differences ?? [];
  const decisions = differences.flatMap((difference) =>
    (difference.earlier && needsDecision(difference) ? [{ ...difference, earlier: difference.earlier }] : []));
  const others = differences.filter((difference) => difference.change !== "unchanged" && !needsDecision(difference));
  const targets = differences.flatMap(({ later }) => (later ? [later] : []));
  const edition = formatPackEdition({ framework: pack.framework, edition: laterEdition });
  const changeText: Record<EditionChange, string> = {
    unchanged: t("editionUnchanged"), changed: t("editionChanged"), moved: t("editionMoved"), divided: t("editionDivided"), new: t("editionNew"),
    removed: t("editionRemoved"),
  };

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || busy) return;
    setBusy(true);
    setError("");
    try {
      await moveEdition(access, pack, laterEdition, decisions.map((difference) => {
        const { identifier } = difference.earlier;
        const chosen = choices[identifier];
        return { earlierIdentifier: identifier, controlIds: controlIds(difference), laterIdentifiers: chosen ? [chosen] : [] };
      }), requestId.current, withRequestTimeout(signal));
      if (!signal.aborted) onMoved();
    } catch (failure) {
      if (signal.aborted || onScopeFailure(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "stale_revision" || code === "request_id_reused") {
        // A choice stays while it is about the same controls; the comparison shows what needs one now. A reused request
        // is a move that was recorded with other choices, which the comparison answers as an edition already replaced.
        requestId.current = createRequestId();
        const shown = controlsByRequirement(differences);
        const { data, error: refused } = await comparison.refetch();
        if (signal.aborted) return;
        if (refused) {
          setError(t("couldNotMoveToTheEdition"));
          return;
        }
        const now = controlsByRequirement(data?.differences ?? []);
        setChoices((current) => Object.fromEntries(Object.entries(current)
          .filter(([identifier]) => shown.get(identifier) === now.get(identifier))));
        setError(t("mappingsChangedReviewAgain"));
      } else {
        setError(code === "pack_superseded" ? t("editionAlreadyReplaced") : t("couldNotMoveToTheEdition"));
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const undecided = decisions.find(({ earlier }) => choices[earlier.identifier] === undefined);
  const { showMissing, missingStatus } = useMissingInput(
    undecided ? [undecided.earlier.identifier, t("chooseWhereTheControlsGo")] : null);

  const content = replaced ? null : comparison.error && !comparison.data ? (
    <PageFailure kind="load" title={t("couldNotCompareTheEditions")} onRetry={() => void comparison.refetch()} />
  ) : !comparison.data ? (
    <RegionSkeleton label={t("comparingTheEditions")} rows={4} />
  ) : (
    <ContentStack>
      <TightStack>
        <Text as="p" color="secondary">{t("moveEditionExplained")}</Text>
        {comparison.data.statedOnTrustCenter && <Text as="p" color="secondary">{t("trustCenterListsNameOnly")}</Text>}
        <InlineFacts items={(["unchanged", "changed", "moved", "divided", "new", "removed"] as const).map((change) => {
          const count = differences.filter((difference) => difference.change === change).length;
          return count > 0 && t("editionChangeCount", { label: changeText[change], value: formatCount(count) });
        })} />
      </TightStack>
      {decisions.length > 0 && (
        <PeekBlock title={t("placeTheControls")}>
          <FormLayout>
            {decisions.map(({ change, earlier, later, controls }) => (
              <Selector
                key={earlier.identifier}
                label={requirementName(earlier)}
                description={[
                  later ? t("editionChangeTo", { label: changeText[change], value: requirementName(later) }) : changeText[change],
                  t("controlsNamed", { value: controls.map((control) => control.title).join(", ") }),
                ].join(" · ")}
                status={missingStatus(earlier.identifier)}
                options={[
                  // What the requirement became comes first, but nobody chose it yet.
                  ...(later ? [{ value: later.identifier, label: requirementName(later) }] : []),
                  { value: UNMAPPED, label: t("leaveUnmapped") },
                  ...targets.filter((target) => target.identifier !== later?.identifier)
                    .map((target) => ({ value: target.identifier, label: requirementName(target) })),
                ]}
                value={choices[earlier.identifier]}
                onChange={(value) => setChoices((current) => ({ ...current, [earlier.identifier]: value }))}
                hasSearch
                isDisabled={busy}
                placeholder={t("chooseARequirementText")}
              />
            ))}
          </FormLayout>
        </PeekBlock>
      )}
      {others.length > 0 && (
        <PeekBlock title={t("otherChanges")}>
          <DividerRows aria-label={t("otherChanges")}>
            {others.map(({ change, earlier, later }) => (
              <TightStack key={`${earlier?.identifier ?? ""}:${later?.identifier ?? ""}`}>
                <Text dir="auto">{requirementName((later ?? earlier)!)}</Text>
                <Text type="supporting" color="secondary" dir="auto">
                  {earlier && later ? t("editionChangeFrom", { label: changeText[change], value: requirementName(earlier) }) : changeText[change]}
                </Text>
              </TightStack>
            ))}
          </DividerRows>
        </PeekBlock>
      )}
    </ContentStack>
  );

  return (
    <FormDrawer
      isOpen
      title={t("moveToEdition", { value: edition })}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={t("moveToThisEdition")}
      isSubmitting={busy}
      isSubmitDisabled={!comparison.data || replaced}
      onMissing={showMissing}
      isDirty={!replaced && Object.keys(choices).length > 0}
      error={replaced ? t("editionAlreadyReplaced") : error || undefined}
    >
      {content}
    </FormDrawer>
  );
}
