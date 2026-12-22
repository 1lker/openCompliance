import { Button } from "@astryxdesign/core/Button";
import { useState, type ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { useActionToast } from "../../ui/feedback";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { Clock, Mail, ShieldCheck } from "lucide-react";
import { DateText } from "../../ui/DateText";
import { EmptyState, PageFailure, PublicMeta, PublicMetaItem, TextLink, type PublicNavItem } from "../../ui/layout";
import { PageHeader } from "../../ui/PageHeader";
import { WrittenText } from "../../ui/WrittenText";
import { PublicContactSection } from "./PublicContactSection";
import { PublicDocumentsSection } from "./PublicDocumentsSection";
import { PublicCommitmentsSection } from "./PublicCommitmentsSection";
import { PublicFaqSection } from "./PublicFaqSection";
import { PublicFrameworksSection } from "./PublicFrameworksSection";
import { PublicSubprocessorsSection } from "./PublicSubprocessorsSection";
import { PUBLIC_SECTIONS } from "./sections";
import { PublicPortalShell, PublicTrustCenterShell } from "./PublicTrustCenterShell";
import { PublicTrustCenterSkeleton } from "./PublicTrustCenterSkeleton";
import { PublicUpdatesSection } from "./PublicUpdatesSection";
import { QuestionnaireForm } from "./QuestionnaireForm";
import { RequestAccessDialog } from "./RequestAccessDialog";
import type { PublicTrustCenterState } from "./types";
import { usePublicBranding } from "./usePublicBranding";
import { useVisitorLanguage, VisitorLanguageMenu } from "./VisitorLanguageMenu";
import { VisitorRequestForm, type VisitorRequest } from "./VisitorRequestForm";


/** The title the server gives a Trust Center whose organisation has not named it. */
const DEFAULT_TITLE = "Trust Center";

/** Anonymous public Trust Center page presenting published documents and optional subprocessor list. */
export function PublicTrustCenterPage({
  state,
  appearanceMenu,
}: {
  state: PublicTrustCenterState;
  appearanceMenu: ReactNode;
}) {
  const { t } = useTranslation("trust-visitor");
  const { t: tc } = useTranslation("trust-center");
  useVisitorLanguage();
  const languageMenu = <VisitorLanguageMenu />;
  const [uploading, setUploading] = useState(false);
  const [form, setForm] = useState<VisitorRequest | null>(null);
  const [requesting, setRequesting] = useState<readonly string[] | null>(null);
  const toast = useActionToast();
  const ready = state.kind === "ready" ? state.data : null;
  usePublicBranding(ready?.brandAccent ?? null, ready?.faviconUrl ?? null);

  if (state.kind === "loading") {
    return (
      <PublicTrustCenterShell languageMenu={languageMenu} appearanceMenu={appearanceMenu}>
        <PublicTrustCenterSkeleton />
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "not_found") {
    return (
      <PublicTrustCenterShell languageMenu={languageMenu} appearanceMenu={appearanceMenu}>
        <EmptyState variant="first-use" headingLevel={1} hint={t("notFoundHint")}>
          {t("notFound")}
        </EmptyState>
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "error") {
    return (
      <PublicTrustCenterShell
        languageMenu={languageMenu}
        appearanceMenu={appearanceMenu}
        pageHeader={<PageHeader title={t("trustCenter")} />}
        notice={(
          <PageFailure
            kind="load"
            headingLevel={2}
            title={t("loadError")}
            description={t("loadHint")}
            isRetrying={state.isFetching}
            onRetry={state.retry}
          />
        )}
      />
    );
  }

  const { data } = state;
  const summary = data.summary?.trim() || null;
  // Until the organisation names itself its title is the page's own name, which the bar then says once.
  const namesThePage = [DEFAULT_TITLE, t("trustCenter")].includes(data.title.trim());
  const showsUpdates = data.updates.length > 0 || data.emailEnabled;
  const showsSubprocessors = data.subprocessorsEnabled && data.subprocessors.length > 0;
  const onRequest = data.documents.filter((doc) => doc.access === "on_request");
  const nav: PublicNavItem[] = [
    data.frameworks.length > 0 && { href: `#${PUBLIC_SECTIONS.frameworks}`, label: tc("framework.title"), count: data.frameworks.length },
    { href: `#${PUBLIC_SECTIONS.documents}`, label: tc("tabs.documents"), count: data.documents.length },
    data.commitments.length > 0 && { href: `#${PUBLIC_SECTIONS.security}`, label: t("nav.security"), count: data.commitments.length },
    showsUpdates && { href: `#${PUBLIC_SECTIONS.updates}`, label: t("updates.title"), count: data.updates.length },
    data.faqs.length > 0 && { href: `#${PUBLIC_SECTIONS.questions}`, label: t("nav.questions"), count: data.faqs.length },
    showsSubprocessors && { href: `#${PUBLIC_SECTIONS.subprocessors}`, label: tc("vendors.title"), count: data.subprocessors.length },
  ].filter((item) => item !== false);

  return (
    <PublicPortalShell
      design={data.design}
      isAccented={data.brandAccent !== null}
      logo={data.logoUrl ? { src: data.logoUrl, name: data.title } : undefined}
      name={data.title}
      tagline={namesThePage ? undefined : t("trustCenter")}
      nav={nav.length > 1 ? nav : undefined}
      navLabel={t("nav.label")}
      languageMenu={languageMenu}
      appearanceMenu={appearanceMenu}
      title={<bdi>{data.title}</bdi>}
      actions={(onRequest.length > 0 || data.questionnaireUploadsEnabled || data.privacyRequestsEnabled) && (
        <>
          {onRequest.length > 0 && (
            <Button label={tc("visitor.request")} variant="primary" onClick={() => setRequesting(onRequest.map((doc) => doc.id))} />
          )}
          {data.questionnaireUploadsEnabled && (
            <Button
              label={t("upload.title")}
              variant={onRequest.length > 0 ? "secondary" : "primary"}
              onClick={() => setUploading(true)}
            />
          )}
          {data.privacyRequestsEnabled && (
            <Button label={t("privacy.title")} variant="secondary" onClick={() => setForm("privacy")} />
          )}
        </>
      )}
      summary={summary && <WrittenText color="secondary">{summary}</WrittenText>}
      meta={(data.contactEmail || data.privacyUrl || data.updatedAt) && (
        <PublicMeta>
          {data.contactEmail && (
            <PublicMetaItem icon={<Mail size={16} />}>
              <TextLink href={`mailto:${data.contactEmail}`}><bdi>{data.contactEmail}</bdi></TextLink>
            </PublicMetaItem>
          )}
          {data.privacyUrl && (
            <PublicMetaItem icon={<ShieldCheck size={16} />}>
              <TextLink href={data.privacyUrl} target="_blank" rel="noopener noreferrer">{tc("contact.privacy")}</TextLink>
            </PublicMetaItem>
          )}
          {data.updatedAt && (
            <PublicMetaItem icon={<Clock size={16} />}>
              {tc("visitor.updated")} <DateText value={data.updatedAt} withTime />
            </PublicMetaItem>
          )}
        </PublicMeta>
      )}
      footer={<PublicPoweredBy />}
      notice={state.refreshFailed ? (
        <PageFailure
          kind="refresh"
          headingLevel={2}
          title={t("refreshError")}
          description={state.loadedAt ? undefined : t("refreshHint")}
          loadedAt={state.loadedAt || undefined}
          isRetrying={state.isFetching}
          onRetry={state.retry}
        />
      ) : undefined}
    >
      {data.frameworks.length > 0 && <PublicFrameworksSection frameworks={data.frameworks} onRequestAccess={setRequesting} />}
      <PublicDocumentsSection documents={data.documents} onRequestAccess={setRequesting} />
      {data.commitments.length > 0 && <PublicCommitmentsSection commitments={data.commitments} />}

      <PublicUpdatesSection
        updates={data.updates}
        onSubscribe={data.emailEnabled ? () => setForm("subscribe") : undefined}
      />

      {data.faqs.length > 0 && <PublicFaqSection faqs={data.faqs} />}

      <PublicContactSection data={data} />

      {showsSubprocessors && (
        <PublicSubprocessorsSection
          enabled={data.subprocessorsEnabled}
          subprocessors={data.subprocessors}
        />
      )}

      <OverlayPresence value={uploading && data.questionnaireUploadsEnabled ? data.slug : null}>
        {(slug) => <QuestionnaireForm key={slug} slug={slug} onClose={() => setUploading(false)} />}
      </OverlayPresence>

      <OverlayPresence value={form}>
        {(kind) => <VisitorRequestForm kind={kind} slug={data.slug} onClose={() => setForm(null)} />}
      </OverlayPresence>

      <OverlayPresence value={requesting}>
        {(selection) => (
          <RequestAccessDialog
            slug={data.slug}
            organizationTitle={data.title}
            documents={onRequest}
            initialSelection={selection}
            ndaRequired={data.ndaRequired}
            onClose={() => setRequesting(null)}
            onSent={() => {
              setRequesting(null);
              toast.done(t("requestSent"));
            }}
          />
        )}
      </OverlayPresence>

    </PublicPortalShell>
  );
}

const PRODUCT = "Open Compliance";

/** The page's footer: what software serves it, as Probo's portal says of itself. */
function PublicPoweredBy() {
  const { t } = useTranslation("trust-visitor");
  return (
    <Text type="supporting" color="secondary">
      <Trans
        t={t}
        i18nKey="poweredBy"
        components={{ product: <TextLink href="https://github.com/1lker/openCompliance" target="_blank" rel="noopener noreferrer">{PRODUCT}</TextLink> }}
      />
    </Text>
  );
}
