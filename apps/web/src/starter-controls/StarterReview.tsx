import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { MouseEvent } from "react";
import { FrameworkCoverage } from "../framework-packs/FrameworkCoverage";
import { packHref } from "../framework-packs/pack-display";
import type { PackSummary } from "../framework-packs/transport";
import { MemberPerson } from "../people/useMemberPeople";
import { ContentStack, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import type { PersonRecord } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";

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
  return (
    <ContentStack>
      {created && (
        <TightStack>
          <Text as="p" weight="semibold">{created.count === 1 ? "1 control created" : `${created.count} controls created`}</Text>
          <Text type="supporting">Owner</Text>
          <MemberPerson person={owner} />
          <Text color="secondary">You can change the owner on each control.</Text>
        </TightStack>
      )}
      <ContentStack as="section" aria-label="Requirements with a control">
        <Text weight="semibold">Requirements with a control</Text>
        {hasFailed ? (
          <Banner status="error" role="alert" title="Could not load the frameworks."
            endContent={<Button label="Retry" variant="secondary" onClick={onRetry} />} />
        ) : isLoading ? (
          <RegionSkeleton label="Loading the frameworks" rows={2} />
        ) : packs.map((pack) => (
          <TightStack key={pack.framework + pack.edition}>
            <Mark kind="framework" id={pack.framework}><Text weight="semibold">{pack.name}</Text></Mark>
            <FrameworkCoverage pack={pack} />
            <Link href={packHref(pack)} hasUnderline onClick={onLeave}>See the requirements</Link>
          </TightStack>
        ))}
      </ContentStack>
    </ContentStack>
  );
}
