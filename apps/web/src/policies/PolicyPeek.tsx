import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { OwnerField } from "../ui/people/OwnerField";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PolicyDate } from "./dates";
import { usePolicyOwnerSave } from "./ownerSave";
import { policyRecordHref, type PolicyRecordTab } from "./policyRoute";
import PolicyStatus, { PolicyNextReview } from "./PolicyStatus";
import type { Policy } from "./transport";

const SECTIONS: readonly { tab: PolicyRecordTab; label: string; description: string }[] = [
  { tab: "revision", label: "Revision", description: "Current policy text, approval and changes" },
  { tab: "acknowledgements", label: "Acknowledgements", description: "Distribution rounds and recipient status" },
  { tab: "controls", label: "Controls", description: "Controls this policy supports" },
  { tab: "history", label: "History", description: "Saved revisions, point-in-time lookup and rosters" },
];

/**
 * Heavy-record side peek for a policy (DESIGN.md 1.2 & 1.3): status, inline owner, effective and
 * next review dates, links to record tabs, and footer with Open full record.
 */
export default function PolicyPeek({
  access,
  policy,
  isOpen,
  canManage,
  focusKey,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onOpenFullRecord,
  onOwnerChanged,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  policy: Policy;
  isOpen: boolean;
  canManage: boolean;
  focusKey?: string | null;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onOpenFullRecord: (policy: Policy, tab?: PolicyRecordTab) => void;
  onOwnerChanged: () => void;
  onAuthFailure: (failure: unknown) => void;
}) {
  const saveOwner = usePolicyOwnerSave(access);
  const retired = policy.retiredAt !== null;
  const sameAsInForce = policy.inForceRevision !== null && policy.inForceRevision === policy.currentRevision;
  const recordHref = policyRecordHref(policy.id);

  return (
    <PeekPanel
      title={policy.title}
      subtitle={`Policy · Revision ${policy.currentRevision}`}
      isOpen={isOpen}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={(
        <Button
          label="Open full record"
          variant="primary"
          href={recordHref}
          onClick={(event) => {
            if (!isPlainLinkClick(event)) return;
            event.preventDefault();
            onOpenFullRecord(policy);
          }}
        />
      )}
    >
      <ContentStack>
        <PolicyStatus state={policy.currentState} />
        <Facts placement="peek">
          <MetadataListItem label="Owner">
            {policy.owner ? (
              <OwnerField
                access={access}
                owner={policy.owner}
                canChange={canManage && !retired}
                onSave={async (memberId, requestId) => {
                  await saveOwner(policy.id, memberId, requestId);
                  onOwnerChanged();
                }}
                onReload={onOwnerChanged}
                onAuthFailure={(failure) => { if (failure) onAuthFailure(failure); }}
              />
            ) : (
              <MemberPerson person={policy.owner} inline />
            )}
          </MetadataListItem>
          <MetadataListItem label={sameAsInForce ? "Effective from" : "In force"}>
            {policy.inForceRevision === null ? (
              <Text color="secondary">Nothing in force yet</Text>
            ) : sameAsInForce ? (
              <PolicyDate value={policy.effectiveFrom} missing="" />
            ) : (
              <Text>
                Revision {policy.inForceRevision} since <PolicyDate value={policy.effectiveFrom} missing="" />
              </Text>
            )}
          </MetadataListItem>
          <MetadataListItem label="Next review">
            <>
              <PolicyNextReview policy={policy} />
              {policy.reviewIntervalMonths !== null && (
                <Text as="span" type="supporting" color="secondary">
                  {" "}
                  · every {policy.reviewIntervalMonths} {policy.reviewIntervalMonths === 1 ? "month" : "months"}
                </Text>
              )}
            </>
          </MetadataListItem>
          <MetadataListItem label="Created">
            <Text as="span" hasTabularNumbers>
              <DateText value={policy.createdAt} /> by{" "}
              <bdi>{personInSentence(policy.createdBy ?? policy.createdByMemberId)}</bdi>
            </Text>
          </MetadataListItem>
        </Facts>
        <PeekBlock title="Sections">
          <Rows aria-label="Policy sections">
            {SECTIONS.map((section) => (
              <ListItem
                key={section.tab}
                label={(
                  <Link
                    href={policyRecordHref(policy.id, { tab: section.tab })}
                    onClick={(event) => {
                      if (!isPlainLinkClick(event)) return;
                      event.preventDefault();
                      onOpenFullRecord(policy, section.tab);
                    }}
                  >
                    {section.label}
                  </Link>
                )}
                description={section.description}
              />
            ))}
          </Rows>
        </PeekBlock>
      </ContentStack>
    </PeekPanel>
  );
}
