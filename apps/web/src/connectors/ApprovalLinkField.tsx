import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { isHttpsLink } from "../shared/httpsLink";
import { APPROVAL_LINK_MAX } from "../shared/limits";
import { TextLink } from "../ui/layout/TextLink";

/** Whether the optional link to an approval is empty or an address the server takes. */
export function isApprovalLinkValid(value: string): boolean {
  return value.trim() === "" || isHttpsLink(value.trim(), APPROVAL_LINK_MAX);
}

/** Where the approver of an emergency change gave the approval: optional, because it may have been given in person. */
export function ApprovalLinkField({ value, onChange, isDisabled, submitted }: {
  value: string;
  onChange: (value: string) => void;
  isDisabled: boolean;
  submitted: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <TextInput
      label={t("providers.common.approvalLink")}
      labelTooltip={t("providers.common.approvalLinkHint")}
      type="url"
      placeholder="https://"
      isOptional
      isDisabled={isDisabled}
      value={value}
      onChange={onChange}
      status={submitted && !isApprovalLinkValid(value) ? { type: "error", message: t("providers.common.approvalLinkInvalid") } : undefined}
    />
  );
}

/** The recorded link, opened in a new tab; nothing when none was given. */
export function ApprovalLink({ url, change }: { url: string | null | undefined; change: string }) {
  const { t } = useTranslation("evidence-connectors");
  if (!url || !isApprovalLinkValid(url)) return null;
  const label = t("providers.common.openApproval");
  return <TextLink href={url} isExternalLink aria-label={`${label}: ${change}`}>{label}</TextLink>;
}
