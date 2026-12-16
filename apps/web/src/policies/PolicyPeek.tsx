import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, InlineFacts } from "../ui/layout";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { OwnerField } from "../ui/people/OwnerField";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PolicyDate } from "./dates";
import { usePolicyOwnerSave } from "./ownerSave";
import { policyRecordHref } from "./policyRoute";
import PolicyStatus, { acknowledgementText, PolicyNextReview } from "./PolicyStatus";
import type { Policy } from "./transport";

/**
 * Heavy-record side peek for a policy (DESIGN.md 1.2 & 1.3): status, inline owner, effective and
 * next review dates, and footer with Open full record.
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
  onOpenFullRecord: (policy: Policy) => void;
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
      status={<PolicyStatus state={policy.currentState} />}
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
          {policy.acknowledgements && (
            <MetadataListItem label="Acknowledgements">
              <Text hasTabularNumbers>{acknowledgementText(policy.acknowledgements)}</Text>
            </MetadataListItem>
          )}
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
            <InlineFacts
              tone="body"
              items={[
                <PolicyNextReview key="date" policy={policy} />,
                policy.reviewIntervalMonths !== null
                  && `every ${policy.reviewIntervalMonths} ${policy.reviewIntervalMonths === 1 ? "month" : "months"}`,
              ]}
            />
          </MetadataListItem>
          <MetadataListItem label="Created">
            <Text as="span" hasTabularNumbers>
              <DateText value={policy.createdAt} /> by{" "}
              <bdi>{personInSentence(policy.createdBy ?? policy.createdByMemberId)}</bdi>
            </Text>
          </MetadataListItem>
        </Facts>
      </ContentStack>
    </PeekPanel>
  );
}
