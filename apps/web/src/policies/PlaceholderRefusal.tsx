import { Banner } from "@astryxdesign/core/Banner";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { Rows } from "../ui/layout";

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
  const count = placeholders.length;
  return (
    <Banner status="error" role="alert" collapsible={{ defaultIsOpen: isOpen }}
      title={count === 1 ? `A placeholder is still in this ${subject}.` : `${count} placeholders are still in this ${subject}.`}
      description={description} endContent={endContent}>
      <Rows aria-label={`Placeholders still in the ${subject}`}>
        {placeholders.map((placeholder) => <ListItem key={placeholder} label={<Text dir="auto">{placeholder}</Text>} />)}
      </Rows>
    </Banner>
  );
}
