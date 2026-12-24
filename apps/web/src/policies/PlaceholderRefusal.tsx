import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { Rows } from "../ui/layout";
import { parsePlaceholderFields } from "./templatePlaceholders";

/**
 * The refusal the server answers when a draft still has template placeholders. The error header holds the count, one
 * line of guidance and the way forward; the server's list sits on the banner's neutral surface, so a long list never
 * turns the header into a slab, and only the header is announced as the alert.
 */
export default function PlaceholderRefusal({ placeholders, subject, description, endContent, isOpen }: {
  placeholders: string[];
  /** What still holds them, as the sentence names it: the draft being submitted, the revision being approved. */
  subject: "draft" | "revision";
  description: string;
  endContent?: ReactNode;
  /** Whether the list shows at first: on a page it is the content, in a drawer it waits above the form it would push down. */
  isOpen: boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const fields = parsePlaceholderFields(placeholders);
  const count = fields.length;
  return (
    <Banner status="error" role="alert" collapsible={{ defaultIsOpen: isOpen }}
      title={t(subject === "draft" ? "policies.draftPlaceholder" : "policies.revisionPlaceholder", { count, value: formatInlineCount(count) })}
      description={description} endContent={endContent}>
      <Rows aria-label={t(subject === "draft" ? "policies.draftPlaceholderList" : "policies.revisionPlaceholderList")}>
        {fields.map(({ id, tokens }) => <ListItem key={id} label={<Text dir="auto">{tokens.join(" ")}</Text>} />)}
      </Rows>
    </Banner>
  );
}
