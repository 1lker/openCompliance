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

/** DESIGN.md section 3 question 8: a page header description is one line of at most 90 characters. */
const HEADER_DESCRIPTION_MAX_CHARS = 90;

function isShortSingleLine(text: string): boolean {
  return !text.includes("\n") && text.length <= HEADER_DESCRIPTION_MAX_CHARS;
}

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
      <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
        <PageHeader title="Trust Center" />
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
      <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
        <PageHeader title="Trust Center" />
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the Trust Center</Heading>}
          description="The Trust Center could not be retrieved. Try again."
          endContent={
            <Button label="Retry" variant="secondary" isLoading={state.isFetching} onClick={state.retry} />
          }
        />
      </PublicTrustCenterShell>
    );
  }

  const { data } = state;
  const trimmedSummary = data.summary?.trim() || null;
  const inlineSummary = trimmedSummary && isShortSingleLine(trimmedSummary) ? trimmedSummary : null;
  const longSummary = trimmedSummary && !inlineSummary ? trimmedSummary : null;

  return (
    <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
      <PageHeader
        title={data.title}
        description={inlineSummary ?? defaultDescription(data)}
      />

      {state.refreshFailed && (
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
      )}

      <PublicTrustCenterFacts data={data} />

      {longSummary && (
        <Region title="Overview" level={2}>
          <WrittenText as="p" type="body" color="secondary">{longSummary}</WrittenText>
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
