import { Download } from "lucide-react";
import { RowActionIcon } from "../../ui/RowAction";
import { useIsNarrow } from "../../ui/breakpoints";
import { useTranslation } from "react-i18next";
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
import { useVisitorLanguage, VisitorLanguageMenu } from "./VisitorLanguageMenu";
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
  const narrow = useIsNarrow();
  const { t } = useTranslation("trust-center");
  useVisitorLanguage();
  const languageMenu = <VisitorLanguageMenu />;
  const [name, setName] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);

  if (state.kind === "loading") {
    return (
      <PublicTrustCenterShell languageMenu={languageMenu} appearanceMenu={appearanceMenu}>
        <PageSkeleton kind="record" label={t("grant.loading")} />
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "not_found" || state.kind === "ended") {
    const ended = state.kind === "ended";
    return (
      <PublicTrustCenterShell languageMenu={languageMenu} appearanceMenu={appearanceMenu}>
        <EmptyState
          headingLevel={1}
          title={ended ? (state.reason === "revoked" ? t("grant.disabled") : t("grant.expired")) : t("grant.missing")}
          description={ended
            ? t("grant.ask")
            : t("grant.check")}
          actions={<ActionLink href={trustCenterHref} label={t("grant.open")} />}
        />
      </PublicTrustCenterShell>
    );
  }

  if (state.kind === "error") {
    return (
      <PublicTrustCenterShell
        languageMenu={languageMenu} appearanceMenu={appearanceMenu}
        pageHeader={<PageHeader title={t("grant.title")} />}
        notice={(
          <PageFailure
            kind="load"
            headingLevel={2}
            title={t("grant.failed")}
            description={t("grant.retry")}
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
      ? { field: "name", message: t("grant.sign") }
      : !accepted
        ? { field: "accepted", message: t("grant.confirm") }
        : null;
    setProblem(next);
    if (next || grant.ndaVersion === null) return;
    state.accept({ name: name.trim(), ndaVersion: grant.ndaVersion });
  }

  return (
    <PublicTrustCenterShell
      languageMenu={languageMenu} appearanceMenu={appearanceMenu}
      pageHeader={<PageHeader title={grant.title} />}
      notice={state.acceptError ? (
        <PageFailure kind="load" headingLevel={2} title={state.acceptError} />
      ) : undefined}
    >
      <Text color="secondary">{t("grant.shared", { name: grant.requesterName, organisation: grant.organisation })}</Text>

      <Facts placement="page">
        <MetadataListItem label={t("grant.ends")}>
          <DateText value={grant.expiresAt} withTime />
        </MetadataListItem>
        {grant.ndaAcceptedAt && (
          <MetadataListItem label={t("requests.accepted")}>
            <InlineFacts>
              <InlineFact><DateText value={grant.ndaAcceptedAt} withTime /></InlineFact>
              {grant.ndaRecordPath && (
                <InlineFact>
                  <Link href={grant.ndaRecordPath} download>{t("grant.copy")}</Link>
                </InlineFact>
              )}
            </InlineFacts>
          </MetadataListItem>
        )}
      </Facts>

      {termsPending && (
        <Region
          title={t("access.nda")}
          description={t("grant.accept")}
          isDescriptionShown
        >
          <ProseMeasure>
            <WrittenText>{grant.ndaText}</WrittenText>
          </ProseMeasure>
          <TextInput
            label={t("fullName")}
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
            label={t("grant.agree")}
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
              label={t("grant.continue")}
              variant="primary"
              isLoading={state.isAccepting}
              isDisabled={state.isAccepting}
              onClick={accept}
            />
          </Actions>
        </Region>
      )}

      <Region title={t("tabs.documents")} level={2}>
        {grant.documents.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={t("grant.none")}
            description={t("grant.withdrawn")}
          />
        ) : (
          <DividerRows as="ul" aria-label={t("grant.title")}>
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
                  <Link href={doc.downloadPath} download={doc.fileName} tooltip={narrow ? t("downloadTitle", { title: doc.title }) : undefined} aria-label={t("downloadTitle", { title: doc.title })}>
                    {narrow ? <RowActionIcon icon={Download} /> : t("download")}
                  </Link>
                ) : (
                  <Text color="secondary">{t("grant.after")}</Text>
                )}
              />
            ))}
          </DividerRows>
        )}
      </Region>
    </PublicTrustCenterShell>
  );
}
