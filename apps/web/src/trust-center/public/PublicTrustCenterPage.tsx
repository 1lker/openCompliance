import { EmptyState } from "@astryxdesign/core/EmptyState";
import type { ReactNode } from "react";
import { PageFailure } from "../../ui/layout";
import { PageHeader } from "../../ui/PageHeader";
import { Region } from "../../ui/Region";
import { WrittenText } from "../../ui/WrittenText";
import { PublicDocumentsSection } from "./PublicDocumentsSection";
import { PublicSubprocessorsSection } from "./PublicSubprocessorsSection";
import { PublicTrustCenterFacts } from "./PublicTrustCenterFacts";
import { PublicTrustCenterShell } from "./PublicTrustCenterShell";
import { PublicTrustCenterSkeleton } from "./PublicTrustCenterSkeleton";
import type { PublicTrustCenter, PublicTrustCenterState } from "./types";

function defaultDescription(data: PublicTrustCenter): string {
  return data.subprocessorsEnabled && data.subprocessors.length > 0
    ? "Published security documents and subprocessors approved for public disclosure."
    : "Security documents approved for public disclosure.";
}

/** Anonymous public Trust Center page presenting published documents and optional subprocessor list. */
export function PublicTrustCenterPage({
  state,
  appearanceMenu,
}: {
  state: PublicTrustCenterState;
  appearanceMenu: ReactNode;
}) {
  if (state.kind === "loading") {
    return (
      <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
        <PublicTrustCenterSkeleton />
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "not_found") {
    return (
      <PublicTrustCenterShell
        appearanceMenu={appearanceMenu}
        pageHeader={<PageHeader title="Trust Center" />}
      >
        <EmptyState
          headingLevel={2}
          title="Trust Center not found"
          description="No Trust Center is available at this address. Check the link with the organization that shared it."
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

  return (
    <PublicTrustCenterShell
      appearanceMenu={appearanceMenu}
      pageHeader={(
        <PageHeader
          title={data.title}
          description={defaultDescription(data)}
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

      <PublicTrustCenterFacts data={data} />

      {summary && (
        <Region title="Overview" level={2}>
          <WrittenText as="p">{summary}</WrittenText>
        </Region>
      )}

      <PublicDocumentsSection documents={data.documents} />

      {data.subprocessorsEnabled && data.subprocessors.length > 0 && (
        <PublicSubprocessorsSection
          enabled={data.subprocessorsEnabled}
          subprocessors={data.subprocessors}
        />
      )}
    </PublicTrustCenterShell>
  );
}
