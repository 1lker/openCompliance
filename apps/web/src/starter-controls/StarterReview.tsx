import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { Text } from "@astryxdesign/core/Text";
import { useId, type MouseEvent } from "react";
import { FrameworkCoverage } from "../framework-packs/FrameworkCoverage";
import {
  entryMappedCount, entryName, entryPack, entryRequirementCount, frameworkEntries, isEntryActive,
} from "../framework-packs/frameworkFamilies";
import { packHref } from "../framework-packs/pack-display";
import type { PackSummary } from "../framework-packs/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, PageFailure, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import type { PersonRecord } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ActionLink } from "../ui/layout/ActionLink";

/**
 * The last step of the starter controls flow: what was added, who owns it, and for each framework
 * how many requirements have a control now and how many still have none.
 */
export function StarterReview({ created, owner, packs, onLeave, isLoading, hasFailed, onRetry }: {
  /** What this flow just created; absent when the flow was reopened on this step. */
  created?: { count: number };
  owner?: PersonRecord | null;
  packs: readonly PackSummary[];
  /** The click handler of a link that takes the person out of the flow, so the flow closes before the page changes. */
  onLeave: (event: MouseEvent) => void;
  isLoading: boolean;
  hasFailed: boolean;
  onRetry: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const headingId = useId();
  return (
    <ContentStack>
      {created && (
        <TightStack>
          <Text type="label">{t("label1ControlsCreated", { count: created.count, value: formatCount(created.count) })}</Text>
          <Text type="supporting">{t("owner")}</Text>
          <MemberPerson person={owner} />
          <Text color="secondary">{t("youCanChangeTheOwnerOnEachControl")}</Text>
        </TightStack>
      )}
      <ContentStack as="section" aria-labelledby={headingId}>
        <Text type="label" id={headingId}>{t("requirementsWithAControl")}</Text>
        {hasFailed ? (
          <PageFailure kind="load" title={t("couldNotLoadTheFrameworks")} onRetry={onRetry} />
        ) : isLoading ? (
          <RegionSkeleton label={t("loadingTheFrameworks")} rows={2} />
        ) : frameworkEntries(packs).map((entry) => {
          // A framework shipped in parts (SOC 2) is one entry, its active parts' counts summed.
          const pack = entryPack(entry);
          if (!pack) return null;
          return (
            <TightStack key={entry.key}>
              <Mark kind="framework" id={pack.framework}><Text weight="semibold">{entryName(entry)}</Text></Mark>
              <FrameworkCoverage
                pack={{ active: isEntryActive(entry), requirementCount: entryRequirementCount(entry), mappedRequirementCount: entryMappedCount(entry) }}
              />
              <ActionLink isFlush href={packHref(pack)} label={t("seeTheRequirements")} onClick={onLeave} />
            </TightStack>
          );
        })}
      </ContentStack>
    </ContentStack>
  );
}
