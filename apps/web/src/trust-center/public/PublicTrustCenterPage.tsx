import { Button } from "@astryxdesign/core/Button";
import { useEffect, useState, type ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { useActionToast } from "../../ui/feedback";
import { InfoDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { Clock, Mail, ShieldCheck } from "lucide-react";
import { DateText } from "../../ui/DateText";
import { EmptyState, PageFailure, PublicMeta, PublicMetaItem, PublicPortalFrame, PublicTrustCenterFrame, TextLink, TightStack, type PublicNavItem } from "../../ui/layout";
import { PageHeader } from "../../ui/PageHeader";
import { WrittenText } from "../../ui/WrittenText";
import { PublicContactSection } from "./PublicContactSection";
import { PublicDocumentsSection } from "./PublicDocumentsSection";
import { PublicPoliciesSection } from "./PublicPoliciesSection";
import { PublicCommitmentsSection } from "./PublicCommitmentsSection";
import { PublicFaqSection } from "./PublicFaqSection";
import { PublicFrameworksSection } from "./PublicFrameworksSection";
import { PublicSubprocessorsSection } from "./PublicSubprocessorsSection";
import { namesThePage } from "./pageName";
import { PUBLIC_SECTIONS } from "./sections";
import { PublicTrustCenterSkeleton } from "./PublicTrustCenterSkeleton";
import { PublicUpdatesSection } from "./PublicUpdatesSection";
import { QuestionnaireForm } from "./QuestionnaireForm";
import { RequestAccessDialog } from "./RequestAccessDialog";
import type { PublicTrustCenterState } from "./types";
import { usePublicBranding } from "./usePublicBranding";
import { useVisitorLanguage, VisitorLanguageMenu } from "./VisitorLanguageMenu";
import { VisitorRequestForm, type VisitorRequest } from "./VisitorRequestForm";

/** The section an address names after `#`; none when what stands there is no encoded text. */
function decodeFragment(hash: string): string {
  try {
    return decodeURIComponent(hash.slice(1));
  } catch {
    return "";
  }
}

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
  /** The address that must confirm the request just sent. It stays on screen, because the visitor has a step to take. */
  const [unconfirmed, setUnconfirmed] = useState<string | null>(null);
  const toast = useActionToast();
  const ready = state.kind === "ready" ? state.data : null;
  const isReady = ready !== null;
  // The browser looked for the section named in the address before the page had drawn it.
  useEffect(() => {
    const id = decodeFragment(window.location.hash);
    if (isReady && id) document.getElementById(id)?.scrollIntoView();
  }, [isReady]);
  usePublicBranding(ready?.brandAccent ?? null, ready?.faviconUrl ?? null);

  if (state.kind === "loading") {
    return (
      <PublicTrustCenterFrame languageMenu={languageMenu} appearanceMenu={appearanceMenu}>
        <PublicTrustCenterSkeleton />
      </PublicTrustCenterFrame>
    );
  }

  if (state.kind === "not_found") {
    return (
      <PublicTrustCenterFrame languageMenu={languageMenu} appearanceMenu={appearanceMenu}>
        <EmptyState variant="first-use" headingLevel={1} hint={t("notFoundHint")}>
          {t("notFound")}
        </EmptyState>
      </PublicTrustCenterFrame>
    );
  }

  if (state.kind === "error") {
    return (
      <PublicTrustCenterFrame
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
  const showsUpdates = data.updates.length > 0 || data.emailEnabled;
  const showsSubprocessors = data.subprocessorsEnabled && data.subprocessors.length > 0;
  // An empty document list says that nothing is published, which policies would contradict.
  const showsDocuments = data.documents.length > 0 || data.policies.length === 0;
  const onRequest = data.documents.filter((doc) => doc.access === "on_request");
  const nav: PublicNavItem[] = [
    data.frameworks.length > 0 && { href: `#${PUBLIC_SECTIONS.frameworks}`, label: tc("framework.title"), count: data.frameworks.length },
    showsDocuments && { href: `#${PUBLIC_SECTIONS.documents}`, label: tc("tabs.documents"), count: data.documents.length },
    data.policies.length > 0 && { href: `#${PUBLIC_SECTIONS.policies}`, label: tc("visitor.policies"), count: data.policies.length },
    data.commitments.length > 0 && { href: `#${PUBLIC_SECTIONS.security}`, label: t("nav.security"), count: data.commitments.length },
    showsUpdates && { href: `#${PUBLIC_SECTIONS.updates}`, label: t("updates.title"), count: data.updates.length },
    data.faqs.length > 0 && { href: `#${PUBLIC_SECTIONS.questions}`, label: t("nav.questions"), count: data.faqs.length },
    showsSubprocessors && { href: `#${PUBLIC_SECTIONS.subprocessors}`, label: tc("vendors.title"), count: data.subprocessors.length },
  ].filter((item) => item !== false);

  return (
    <PublicPortalFrame
      design={data.design}
      isAccented={data.brandAccent !== null}
      logo={data.logoUrl ? { src: data.logoUrl, name: data.title } : undefined}
      name={data.title}
      tagline={namesThePage(data.title, t("trustCenter")) ? undefined : t("trustCenter")}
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
      {showsDocuments && <PublicDocumentsSection documents={data.documents} onRequestAccess={setRequesting} />}
      {data.policies.length > 0 && <PublicPoliciesSection policies={data.policies} />}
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
            onSent={(confirmByEmail, email) => {
              setRequesting(null);
              if (confirmByEmail) setUnconfirmed(email);
              else toast.done(t("requestSent"));
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={unconfirmed}>
        {(email) => (
          <InfoDialog title={t("request.sentTitle")} closeLabel={t("close")} onClose={() => setUnconfirmed(null)}>
            <TightStack>
              <Text weight="semibold" wordBreak="break-word"><bdi>{email}</bdi></Text>
              <Text>{t("request.sent")}</Text>
              <Text color="secondary">{t("request.sentLimit")}</Text>
            </TightStack>
          </InfoDialog>
        )}
      </OverlayPresence>

    </PublicPortalFrame>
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
