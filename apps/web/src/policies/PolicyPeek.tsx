import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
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
  const { t } = useTranslation("policies-risks-checks");
  const saveOwner = usePolicyOwnerSave(access);
  const retired = policy.retiredAt !== null;
  const sameAsInForce = policy.inForceRevision !== null && policy.inForceRevision === policy.currentRevision;
  const recordHref = policyRecordHref(policy.id);

  return (
    <PeekPanel
      title={policy.title}
      subtitle={t("policies.policySubtitle", { value: formatInlineCount(policy.currentRevision) })}
      status={<PolicyStatus state={policy.currentState} />}
      isOpen={isOpen}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={(
        <Button
          label={t("policies.openFullRecord")}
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
          <MetadataListItem label={t("policies.owner")}>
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
            <MetadataListItem label={t("policies.acknowledgements")}>
              <Text hasTabularNumbers>{acknowledgementText(policy.acknowledgements)}</Text>
            </MetadataListItem>
          )}
          <MetadataListItem label={sameAsInForce ? t("policies.effectiveFrom") : t("policies.inForce")}>
            {policy.inForceRevision === null ? (
              <Text color="secondary">{t("policies.nothingInForceYet")}</Text>
            ) : sameAsInForce ? (
              <PolicyDate value={policy.effectiveFrom} missing="" />
            ) : (
              <Text>
                <Trans ns="policies-risks-checks" i18nKey="policies.effectiveSince"
                  values={{ revision: formatInlineCount(policy.inForceRevision) }}
                  components={{ date: <PolicyDate value={policy.effectiveFrom} missing="" /> }} />
              </Text>
            )}
          </MetadataListItem>
          <MetadataListItem label={t("policies.nextReview")}>
            <InlineFacts
              tone="body"
              items={[
                <PolicyNextReview key="date" policy={policy} />,
                policy.reviewIntervalMonths !== null
                  && t("policies.intervalInline", { count: policy.reviewIntervalMonths, value: formatInlineCount(policy.reviewIntervalMonths) }),
              ]}
            />
          </MetadataListItem>
          <MetadataListItem label={t("policies.created")}>
            <Text as="span" hasTabularNumbers>
              <Trans ns="policies-risks-checks" i18nKey="policies.createdBy" components={{
                date: <DateText value={policy.createdAt} />,
                person: <bdi>{personInSentence(policy.createdBy ?? policy.createdByMemberId)}</bdi>,
              }} />
            </Text>
          </MetadataListItem>
        </Facts>
      </ContentStack>
    </PeekPanel>
  );
}
