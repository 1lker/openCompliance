import { useTranslation } from "react-i18next";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Text } from "@astryxdesign/core/Text";
import { CircleHelp } from "lucide-react";
import { DividerRows, ProseMeasure, PublicPanel, PublicSection } from "../../ui/layout";
import { PUBLIC_SECTIONS } from "./sections";
import { WrittenText } from "../../ui/WrittenText";
import type { TrustCenterFaq } from "./types";

/**
 * DESIGN.md pattern 18 (Region with rows): the questions the organisation answers before anyone
 * asks, each closed until the visitor opens it.
 */
export function PublicFaqSection({ faqs }: { faqs: readonly TrustCenterFaq[] }) {
  const { t } = useTranslation("trust-center");
  return (
    <PublicSection id={PUBLIC_SECTIONS.questions} title={t("faq.title")} icon={<CircleHelp size={18} />}>
      <PublicPanel>
      <DividerRows as="ul" aria-label={t("faq.title")}>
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
      </PublicPanel>
    </PublicSection>
  );
}
