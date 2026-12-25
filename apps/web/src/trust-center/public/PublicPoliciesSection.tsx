import { Text } from "@astryxdesign/core/Text";
import { BookOpenText, FileText } from "lucide-react";
import { useTranslation } from "react-i18next";
import { ApiError } from "../../shared/apiError";
import { saveBlob } from "../../shared/download";
import { DateText } from "../../ui/DateText";
import { useActionToast } from "../../ui/feedback";
import { formatCount } from "../../ui/format";
import { InlineFact, InlineFacts, ItemLines, PublicDocumentRow, PublicDownload, PublicRows, PublicSection } from "../../ui/layout";
import { WrittenText } from "../../ui/WrittenText";
import { PUBLIC_SECTIONS } from "./sections";
import { fetchPolicyFile } from "./transport";
import type { PublicTrustCenterPolicy } from "./types";

/** The policies the organisation chose to show, each as the revision in force, which downloads as a PDF. */
export function PublicPoliciesSection({ policies }: { policies: readonly PublicTrustCenterPolicy[] }) {
  const { t } = useTranslation("trust-center");
  const { t: tv } = useTranslation("trust-visitor");
  const toast = useActionToast();

  async function download(policy: PublicTrustCenterPolicy) {
    toast.clearFailures();
    try {
      saveBlob(await fetchPolicyFile(policy.downloadPath), `${policy.title}.pdf`);
    } catch (failure) {
      const isRefused = failure instanceof ApiError && failure.status === 429;
      toast.failed(tv(isRefused ? "download.wait" : "download.failure", { title: policy.title }));
    }
  }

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
                onFetch={() => download(policy)}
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
