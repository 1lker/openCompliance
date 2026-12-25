import { Text } from "@astryxdesign/core/Text";
import { Trans, useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { InlineFacts, ListRow, Rows, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import type { AuditedPolicyException } from "./assurance";

/** One dated step of an exception with the person who took it. */
function Step({ step, at, name }: { step: "proposed" | "approved" | "ended"; at: string; name: string }) {
  return (
    <Trans
      ns="audit-engagements"
      i18nKey={`policyExceptions.${step}`}
      values={{ name }}
      components={{ date: <DateText value={at} /> }}
    />
  );
}

/** The exceptions to a pinned policy that were in force during the engagement's window. */
export function AuditedExceptions({ exceptions }: { exceptions: readonly AuditedPolicyException[] }) {
  const { t } = useTranslation("audit-engagements");
  if (exceptions.length === 0) return <Text color="secondary">{t("policyExceptions.none")}</Text>;
  return (
    <>
      {exceptions.some((exception) => exception.exempt === null) && (
        <Text color="secondary">{t("policyExceptions.withheld")}</Text>
      )}
      <Rows kind="log" aria-label={t("policyExceptions.title")}>
        {exceptions.map((exception) => (
          <ListRow
            key={exception.id}
            title={exception.exempt ?? t(exception.exemptsPerson ? "policyExceptions.person" : "policyExceptions.thing")}
            meta={(
              <InlineFacts
                items={[
                  <Trans
                    ns="audit-engagements"
                    i18nKey="policyExceptions.until"
                    components={{ date: <DateText value={exception.expiresOn} /> }}
                  />,
                  exception.end
                    ? <Step step="ended" at={exception.end.endedAt} name={exception.end.endedBy.displayName} />
                    : undefined,
                ]}
              />
            )}
            body={(
              <TightStack>
                {exception.reason && <WrittenText>{exception.reason}</WrittenText>}
                <Text type="supporting" color="secondary">
                  <Step step="proposed" at={exception.proposedAt} name={exception.proposedBy.displayName} />
                </Text>
                <Text type="supporting" color="secondary">
                  <Step step="approved" at={exception.approvedAt} name={exception.approvedBy.displayName} />
                </Text>
                {exception.singleOperator && <Text type="supporting">{t("noIndependentApprover")}</Text>}
                {exception.approvalReason && <WrittenText color="secondary">{exception.approvalReason}</WrittenText>}
              </TightStack>
            )}
          />
        ))}
      </Rows>
    </>
  );
}
