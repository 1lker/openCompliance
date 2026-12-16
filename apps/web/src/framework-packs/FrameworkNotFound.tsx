import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { workspaceHref } from "../routes/paths";
import { useRecordTitle } from "../ui/documentTitle";
import { Page } from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { RecordNotFound } from "../ui/states";

const FRAMEWORKS_BASE_BREADCRUMBS = [
  { get label() { return translate("program"); } },
  { get label() { return translate("frameworks"); }, href: workspaceHref("frameworks") },
];

/** The not-found page for a malformed or unknown framework pack URL. */
export function FrameworkNotFound() {
  const { t } = useTranslation("controls-frameworks");
  useRecordTitle(t("frameworkNotFound"));
  return (
    <PageHostProvider areaBreadcrumbs={FRAMEWORKS_BASE_BREADCRUMBS}>
      <Page
        type="record"
        title={t("framework")}
        breadcrumbs={(
          <Breadcrumbs label={t("frameworkNavigation")}>
            <BreadcrumbItem href={workspaceHref("frameworks")}>{t("frameworks")}</BreadcrumbItem>
            <BreadcrumbItem isCurrent>{t("framework")}</BreadcrumbItem>
          </Breadcrumbs>
        )}
      >
        <RecordNotFound title={t("frameworkNotFound")} back={{ href: workspaceHref("frameworks"), label: t("backToFrameworks") }} />
      </Page>
    </PageHostProvider>
  );
}
