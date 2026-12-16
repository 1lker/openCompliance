import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Text } from "@astryxdesign/core/Text";
import { DividerRows, ProseMeasure } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { WrittenText } from "../../ui/WrittenText";
import type { TrustCenterFaq } from "./types";

/**
 * DESIGN.md pattern 18 (Region with rows): the questions the organisation answers before anyone
 * asks, each closed until the visitor opens it.
 */
export function PublicFaqSection({ faqs }: { faqs: readonly TrustCenterFaq[] }) {
  return (
    <Region title="Questions and answers" level={2}>
      <DividerRows as="ul" aria-label="Questions and answers">
        {faqs.map((faq, index) => (
          <Collapsible
            key={`${index}:${faq.question}`}
            defaultIsOpen={false}
            trigger={<Text weight="semibold"><bdi>{faq.question}</bdi></Text>}
          >
            <ProseMeasure>
              <WrittenText color="secondary">{faq.answer}</WrittenText>
            </ProseMeasure>
          </Collapsible>
        ))}
      </DividerRows>
    </Region>
  );
}
