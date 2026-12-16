import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useState, type ReactNode } from "react";
import { useActionToast } from "../../ui/feedback";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { ContentStack, PageFailure, ProseMeasure } from "../../ui/layout";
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
import { RequestAccessDialog } from "./RequestAccessDialog";
import type { PublicTrustCenterState } from "./types";
import { usePublicBranding } from "./usePublicBranding";

/** Anonymous public Trust Center page presenting published documents and optional subprocessor list. */
export function PublicTrustCenterPage({
  state,
  appearanceMenu,
}: {
  state: PublicTrustCenterState;
  appearanceMenu: ReactNode;
}) {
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
        <EmptyState
          headingLevel={1}
          title="Trust Center not found"
          description="Check the link with the organization that shared it."
        />
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "error") {
    return (
      <PublicTrustCenterShell
        appearanceMenu={appearanceMenu}
        pageHeader={<PageHeader title="Trust Center" />}
        notice={(
          <PageFailure
            kind="load"
            headingLevel={2}
            title="Could not load the Trust Center"
            description="The Trust Center could not be retrieved. Try again."
            isRetrying={state.isFetching}
            onRetry={state.retry}
          />
        )}
      />
    );
  }

  const { data } = state;
  const summary = data.summary?.trim() || null;
  const hasMultiLineSummary = summary !== null && summary.includes("\n");

  return (
    <PublicTrustCenterShell
      appearanceMenu={appearanceMenu}
      pageHeader={hasMultiLineSummary ? (
        <ContentStack>
          <PageHeader title={data.title} />
          <ProseMeasure>
            <WrittenText color="secondary">{summary}</WrittenText>
          </ProseMeasure>
        </ContentStack>
      ) : (
        <PageHeader
          title={data.title}
          description={summary ?? undefined}
        />
      )}
      notice={state.refreshFailed ? (
        <PageFailure
          kind="refresh"
          headingLevel={2}
          title="Could not refresh the Trust Center"
          description={state.loadedAt ? undefined : "Showing the last loaded results."}
          loadedAt={state.loadedAt || undefined}
          isRetrying={state.isFetching}
          onRetry={state.retry}
        />
      ) : undefined}
    >
      {data.updatedAt && <PublicTrustCenterFacts data={data} />}

      {data.frameworks.length > 0 && <PublicFrameworksSection frameworks={data.frameworks} />}

      <PublicDocumentsSection documents={data.documents} onRequestAccess={setRequesting} />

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
              toast.done("Request sent");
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
