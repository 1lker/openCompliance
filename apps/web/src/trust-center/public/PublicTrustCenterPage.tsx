import { Button } from "@astryxdesign/core/Button";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { useActionToast } from "../../ui/feedback";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { ContentStack, EmptyState, PageFailure, ProseMeasure } from "../../ui/layout";
import { PageHeader } from "../../ui/PageHeader";
import { WrittenText } from "../../ui/WrittenText";
import { PublicContactSection } from "./PublicContactSection";
import { PublicDocumentsSection } from "./PublicDocumentsSection";
import { PublicFaqSection } from "./PublicFaqSection";
import { PublicFrameworksSection } from "./PublicFrameworksSection";
import { PublicSubprocessorsSection } from "./PublicSubprocessorsSection";
import { PublicTrustCenterFacts } from "./PublicTrustCenterFacts";
import { PublicTrustCenterShell } from "./PublicTrustCenterShell";
import { PublicTrustCenterSkeleton } from "./PublicTrustCenterSkeleton";
import { PublicUpdatesSection } from "./PublicUpdatesSection";
import { QuestionnaireForm } from "./QuestionnaireForm";
import { RequestAccessDialog } from "./RequestAccessDialog";
import type { PublicTrustCenterState } from "./types";
import { usePublicBranding } from "./usePublicBranding";
import { VisitorRequestForm, type VisitorRequest } from "./VisitorRequestForm";

/** Anonymous public Trust Center page presenting published documents and optional subprocessor list. */
export function PublicTrustCenterPage({
  state,
  appearanceMenu,
}: {
  state: PublicTrustCenterState;
  appearanceMenu: ReactNode;
}) {
  const { t } = useTranslation("trust-visitor");
  const [uploading, setUploading] = useState(false);
  const [form, setForm] = useState<VisitorRequest | null>(null);
  const [requesting, setRequesting] = useState<readonly string[] | null>(null);
  const toast = useActionToast();
  const ready = state.kind === "ready" ? state.data : null;
  usePublicBranding(ready?.brandAccent ?? null, ready?.faviconUrl ?? null);

  if (state.kind === "loading") {
    return (
      <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
        <PublicTrustCenterSkeleton />
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "not_found") {
    return (
      <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
        <EmptyState variant="first-use" headingLevel={1} hint={t("notFoundHint")}>
          {t("notFound")}
        </EmptyState>
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "error") {
    return (
      <PublicTrustCenterShell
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

  return (
    <PublicTrustCenterShell
      logo={data.logoUrl ? { src: data.logoUrl, name: data.title } : undefined}
      appearanceMenu={appearanceMenu}
      pageHeader={(
        <PageHeader
          title={data.title}
          primaryAction={data.questionnaireUploadsEnabled && (
            <Button label={t("upload.title")} variant="primary" onClick={() => setUploading(true)} />
          )}
          secondaryActions={data.privacyRequestsEnabled && (
            <Button label={t("privacy.title")} variant="secondary" onClick={() => setForm("privacy")} />
          )}
        />
      )}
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
      {(data.updatedAt || summary) && (
        <ContentStack>
          {data.updatedAt && <PublicTrustCenterFacts data={data} />}
          {summary && (
            <ProseMeasure>
              <WrittenText color="secondary">{summary}</WrittenText>
            </ProseMeasure>
          )}
        </ContentStack>
      )}

      {data.frameworks.length > 0 && <PublicFrameworksSection frameworks={data.frameworks} />}

      <PublicDocumentsSection documents={data.documents} onRequestAccess={setRequesting} />

      <PublicUpdatesSection
        updates={data.updates}
        onSubscribe={data.emailEnabled ? () => setForm("subscribe") : undefined}
      />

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
            documents={data.documents.filter((doc) => doc.access === "on_request")}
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

      {data.faqs.length > 0 && <PublicFaqSection faqs={data.faqs} />}

      {data.subprocessorsEnabled && data.subprocessors.length > 0 && (
        <PublicSubprocessorsSection
          enabled={data.subprocessorsEnabled}
          subprocessors={data.subprocessors}
        />
      )}

      <PublicContactSection data={data} />
    </PublicTrustCenterShell>
  );
}
