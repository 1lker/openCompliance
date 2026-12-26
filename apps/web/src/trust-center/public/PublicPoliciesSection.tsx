import { Text } from "@astryxdesign/core/Text";
import { BookOpenText, FileText } from "lucide-react";
import { useTranslation } from "react-i18next";
import { DateText } from "../../ui/DateText";
import { formatCount } from "../../ui/format";
import { InlineFact, InlineFacts, ItemLines, PublicDocumentRow, PublicDownload, PublicRows, PublicSection } from "../../ui/layout";
import { WrittenText } from "../../ui/WrittenText";
import { PUBLIC_SECTIONS } from "./sections";
import type { PublicTrustCenterPolicy } from "./types";
import { usePublicDownload } from "./usePublicDownload";

/** The policies the organisation chose to show, each as the revision in force, which downloads as a PDF. */
export function PublicPoliciesSection({ policies }: { policies: readonly PublicTrustCenterPolicy[] }) {
  const { t } = useTranslation("trust-center");
  const download = usePublicDownload();

  return (
    <PublicSection id={PUBLIC_SECTIONS.policies} title={t("visitor.policies")} icon={<BookOpenText size={18} />}>
      <PublicRows aria-label={t("visitor.policies")}>
        {policies.map((policy) => (
          <PublicDocumentRow
            key={policy.id}
            icon={<FileText size={18} />}
            action={(
              <PublicDownload
                href={policy.downloadPath}
                onFetch={(href) => download(href, policy.title)}
                label={t("download")}
                aria-label={t("downloadTitle", { title: policy.title })}
              />
            )}
            facts={(
              <InlineFacts>
                <InlineFact>{t("visitor.pdf")}</InlineFact>
                <InlineFact>{t("visitor.revision", { value: formatCount(policy.revision) })}</InlineFact>
                <InlineFact>{t("visitor.effective")} <DateText value={policy.effectiveFrom} /></InlineFact>
              </InlineFacts>
            )}
          >
            <ItemLines
              lead={<Text weight="semibold"><bdi>{policy.title}</bdi></Text>}
              body={policy.summary ? <WrittenText color="secondary">{policy.summary}</WrittenText> : undefined}
            />
          </PublicDocumentRow>
        ))}
      </PublicRows>
    </PublicSection>
  );
}
