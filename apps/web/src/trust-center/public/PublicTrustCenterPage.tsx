import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import type { ReactNode } from "react";
import { DateText } from "../../ui/DateText";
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
  return data.subprocessorsEnabled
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
          <Banner
            status="error"
            role="alert"
            title={<Heading level={2}>Could not load the Trust Center</Heading>}
            description="The Trust Center could not be retrieved. Try again."
            endContent={
              <Button label="Retry" variant="secondary" isLoading={state.isFetching} onClick={state.retry} />
            }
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
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>Could not refresh the Trust Center</Heading>}
          description={
            state.loadedAt ? (
              <>Showing results loaded <DateText value={state.loadedAt} withTime />.</>
            ) : (
              "Showing the last loaded results."
            )
          }
          endContent={
            <Button label="Retry" variant="secondary" isLoading={state.isFetching} onClick={state.retry} />
          }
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

      {data.subprocessorsEnabled && (
        <PublicSubprocessorsSection
          enabled={data.subprocessorsEnabled}
          subprocessors={data.subprocessors}
        />
      )}
    </PublicTrustCenterShell>
  );
}
