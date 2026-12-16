import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState, type ReactNode } from "react";
import { formatBytes } from "../../evidence-documents/transport";
import { DateText } from "../../ui/DateText";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import { Actions, DividerRows, Facts, InlineFact, InlineFacts, ItemLines, PageFailure, ProseMeasure } from "../../ui/layout";
import { PageHeader } from "../../ui/PageHeader";
import { Region } from "../../ui/Region";
import { RowWithAction } from "../../ui/RowWithAction";
import { PageSkeleton } from "../../ui/states/PageSkeleton";
import { WrittenText } from "../../ui/WrittenText";
import { PublicTrustCenterShell } from "./PublicTrustCenterShell";
import type { AccessGrantState } from "./useAccessGrant";
import { ActionLink } from "../../ui/layout/ActionLink";

type Field = "name" | "accepted";

/**
 * The page an approved Trust Center access link opens (IAN-76): the confidentiality terms to
 * accept first when the organization set them, then the documents the grant opens.
 * DESIGN.md "Frames by page type": the public 960 px column, a facts strip and Regions.
 */
export function AccessGrantPage({
  state,
  appearanceMenu,
  trustCenterHref,
}: {
  state: AccessGrantState;
  appearanceMenu: ReactNode;
  trustCenterHref: string;
}) {
  const [name, setName] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);

  if (state.kind === "loading") {
    return (
      <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
        <PageSkeleton kind="record" label="Loading shared documents" />
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "not_found" || state.kind === "ended") {
    const ended = state.kind === "ended";
    return (
      <PublicTrustCenterShell appearanceMenu={appearanceMenu}>
        <EmptyState
          headingLevel={1}
          title={ended ? (state.reason === "revoked" ? "This link was turned off" : "This link has expired") : "Link not found"}
          description={ended
            ? "Ask the organization that shared it for a new link."
            : "Check that you copied the whole link, or ask the organization that shared it for a new one."}
          actions={<ActionLink href={trustCenterHref} label="Open the Trust Center" />}
        />
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "error") {
    return (
      <PublicTrustCenterShell
        appearanceMenu={appearanceMenu}
        pageHeader={<PageHeader title="Shared documents" />}
        notice={(
          <PageFailure
            kind="load"
            headingLevel={2}
            title="Could not load the shared documents"
            description="Try again in a moment."
            isRetrying={state.isFetching}
            onRetry={state.retry}
          />
        )}
      />
    );
  }

  const { grant } = state;
  const termsPending = grant.ndaText !== null && grant.ndaAcceptedAt === null;

  function accept() {
    if (state.kind !== "ready" || state.isAccepting) return;
    const next: FieldProblem<Field> | null = !name.trim()
      ? { field: "name", message: "Type your full name to sign." }
      : !accepted
        ? { field: "accepted", message: "Confirm that you accept the agreement." }
        : null;
    setProblem(next);
    if (next || grant.ndaVersion === null) return;
    state.accept({ name: name.trim(), ndaVersion: grant.ndaVersion });
  }

  return (
    <PublicTrustCenterShell
      appearanceMenu={appearanceMenu}
      pageHeader={(
        <PageHeader
          title={grant.title}
          description={`Documents shared with ${grant.requesterName}, ${grant.organisation}.`}
        />
      )}
      notice={state.acceptError ? (
        <PageFailure kind="load" headingLevel={2} title={state.acceptError} />
      ) : undefined}
    >
      <Facts placement="page">
        <MetadataListItem label="Access ends">
          <DateText value={grant.expiresAt} withTime />
        </MetadataListItem>
        {grant.ndaAcceptedAt && (
          <MetadataListItem label="Agreement accepted">
            <InlineFacts>
              <InlineFact><DateText value={grant.ndaAcceptedAt} withTime /></InlineFact>
              {grant.ndaRecordPath && (
                <InlineFact>
                  <Link href={grant.ndaRecordPath} download>Download your signed copy</Link>
                </InlineFact>
              )}
            </InlineFacts>
          </MetadataListItem>
        )}
      </Facts>

      {termsPending && (
        <Region
          title="Confidentiality agreement"
          description="Accept it to download the documents. Your name and the time are recorded."
        >
          <ProseMeasure>
            <WrittenText>{grant.ndaText}</WrittenText>
          </ProseMeasure>
          <TextInput
            label="Full name"
            value={name}
            autoComplete="name"
            isDisabled={state.isAccepting}
            onChange={(value) => {
              setName(value);
              if (problem?.field === "name") setProblem(null);
            }}
            status={fieldStatus(problem, "name")}
          />
          <CheckboxInput
            label="I have read and accept this agreement"
            value={accepted}
            isDisabled={state.isAccepting}
            onChange={(value) => {
              setAccepted(value);
              if (problem?.field === "accepted") setProblem(null);
            }}
            status={fieldStatus(problem, "accepted")}
          />
          <Actions>
            <Button
              label="Accept and continue"
              variant="primary"
              isLoading={state.isAccepting}
              isDisabled={state.isAccepting}
              onClick={accept}
            />
          </Actions>
        </Region>
      )}

      <Region title="Documents" level={2}>
        {grant.documents.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No documents available"
            description="The documents shared with you were withdrawn. Ask the organization for a new link."
          />
        ) : (
          <DividerRows as="ul" aria-label="Shared documents">
            {grant.documents.map((doc) => (
              <RowWithAction
                key={doc.id}
                summary={(
                  <ItemLines
                    lead={<Text weight="semibold">{doc.title}</Text>}
                    supporting={(
                      <InlineFacts>
                        <InlineFact><bdi>{doc.fileName}</bdi></InlineFact>
                        <InlineFact>{formatBytes(doc.sizeBytes)}</InlineFact>
                      </InlineFacts>
                    )}
                    body={doc.summary ? <WrittenText color="secondary">{doc.summary}</WrittenText> : undefined}
                  />
                )}
                action={doc.downloadPath ? (
                  <Link href={doc.downloadPath} download={doc.fileName} aria-label={`Download ${doc.title}`}>
                    Download
                  </Link>
                ) : (
                  <Text color="secondary">After you accept</Text>
                )}
              />
            ))}
          </DividerRows>
        )}
      </Region>
    </PublicTrustCenterShell>
  );
}
