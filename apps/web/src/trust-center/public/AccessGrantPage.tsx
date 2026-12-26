import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { FileText, Lock } from "lucide-react";
import { useState, type ReactNode } from "react";
import { formatBytes } from "../../shared/fileSize";
import { focusFirstInvalidNextFrame } from "../../shared/formFocus";
import { useTrackUnsavedChanges } from "../../shared/unsavedChanges";
import { DateText } from "../../ui/DateText";
import { fieldStatus, type FieldProblem } from "../../ui/feedback";
import {
  Actions, Facts, InlineFact, InlineFacts, ItemLines, PageFailure, PublicAgreement, PublicDocumentRow, PublicDownload, PublicRows, PublicSection,
  PublicTrustCenterFrame,
} from "../../ui/layout";
import { PageHeader } from "../../ui/PageHeader";
import { PageSkeleton } from "../../ui/states/PageSkeleton";
import { WrittenText } from "../../ui/WrittenText";
import { namesThePage } from "./pageName";
import { PUBLIC_SECTIONS } from "./sections";
import { useVisitorLanguage, VisitorLanguageMenu } from "./VisitorLanguageMenu";
import type { AccessGrantState } from "./useAccessGrant";
import { usePublicDownload } from "./usePublicDownload";
import { ActionLink } from "../../ui/layout/ActionLink";

type Field = "name" | "accepted";

/**
 * The page an approved Trust Center access link opens (IAN-76): the confidentiality terms to
 * accept first when the organization set them, then the documents the grant opens.
 * DESIGN.md "Frames by page type": the public 960 px column, a facts strip and the portal's own sections.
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
  const { t } = useTranslation("trust-center");
  const { t: tv } = useTranslation("trust-visitor");
  useVisitorLanguage();
  const languageMenu = <VisitorLanguageMenu />;
  const download = usePublicDownload();
  const [name, setName] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const isSigning = state.kind === "ready" && state.grant.documents.length > 0
    && state.grant.ndaText !== null && state.grant.ndaAcceptedAt === null;
  useTrackUnsavedChanges(isSigning && (name !== "" || accepted), t("access.nda"));

  if (state.kind === "loading") {
    return (
      <PublicTrustCenterFrame languageMenu={languageMenu} appearanceMenu={appearanceMenu}>
        <PageSkeleton kind="record" label={t("grant.loading")} />
      </PublicTrustCenterFrame>
    );
  }

  if (state.kind === "not_found" || state.kind === "ended") {
    const ended = state.kind === "ended";
    return (
      <PublicTrustCenterFrame languageMenu={languageMenu} appearanceMenu={appearanceMenu}>
        <EmptyState
          headingLevel={1}
          title={ended ? (state.reason === "revoked" ? t("grant.disabled") : t("grant.expired")) : t("grant.missing")}
          description={ended
            ? t("grant.ask")
            : t("grant.check")}
          actions={<ActionLink href={trustCenterHref} label={t("grant.open")} />}
        />
      </PublicTrustCenterFrame>
    );
  }

  if (state.kind === "error") {
    return (
      <PublicTrustCenterFrame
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
  const nameProblem: FieldProblem<Field> | null = state.nameError ? { field: "name", message: state.nameError } : null;

  function accept(form: HTMLFormElement) {
    if (state.kind !== "ready" || state.isAccepting) return;
    const next: FieldProblem<Field> | null = !name.trim()
      ? { field: "name", message: t("grant.sign") }
      : !accepted
        ? { field: "accepted", message: t("grant.confirm") }
        : null;
    setProblem(next);
    if (next) focusFirstInvalidNextFrame(form);
    if (next || grant.ndaVersion === null) return;
    state.accept({ name: name.trim(), ndaVersion: grant.ndaVersion });
  }

  return (
    <PublicTrustCenterFrame
      name={grant.title}
      tagline={namesThePage(grant.title, tv("trustCenter")) ? undefined : tv("trustCenter")}
      languageMenu={languageMenu} appearanceMenu={appearanceMenu}
      pageHeader={<PageHeader title={grant.title} />}
    >
      <Text color="secondary">
        {/* A name that ends in a full stop, such as "A.Ş.", ends the sentence too. */}
        {t("grant.shared", { name: grant.requesterName, organisation: grant.organisation }).replace(/\.\.$/, ".")}
      </Text>

      <Facts placement="page">
        <MetadataListItem label={t("grant.ends")}>
          <DateText value={grant.expiresAt} withTime />
        </MetadataListItem>
        {grant.ndaAcceptedAt && (
          <MetadataListItem label={t("requests.accepted")}>
            <DateText value={grant.ndaAcceptedAt} withTime />
          </MetadataListItem>
        )}
      </Facts>

      {isSigning && (
        <PublicSection id="agreement" title={t("access.nda")} description={t("grant.accept")}>
          <PublicAgreement text={<WrittenText>{grant.ndaText}</WrittenText>} onSubmit={accept}>
            <TextInput
              label={t("fullName")}
              value={name}
              autoComplete="name"
              isDisabled={state.isAccepting}
              onChange={(value) => {
                setName(value);
                if (problem?.field === "name") setProblem(null);
                state.clearErrors();
              }}
              status={fieldStatus(problem ?? nameProblem, "name")}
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
            {state.acceptError && <PageFailure kind="load" headingLevel={3} title={state.acceptError} />}
            <Actions>
              <Button
                type="submit"
                label={t("grant.continue")}
                variant="primary"
                isLoading={state.isAccepting}
                isDisabled={state.isAccepting}
              />
            </Actions>
          </PublicAgreement>
        </PublicSection>
      )}

      <PublicSection
        id={PUBLIC_SECTIONS.documents}
        title={t("tabs.documents")}
        actions={grant.ndaAcceptedAt && grant.ndaRecordPath ? (
          <PublicDownload href={grant.ndaRecordPath} onFetch={(href) => download(href, t("access.nda"))} label={t("grant.copy")} />
        ) : undefined}
      >
        {grant.documents.length === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={t("grant.none")}
            description={t("grant.withdrawn")}
            actions={<ActionLink href={trustCenterHref} label={t("grant.open")} />}
          />
        ) : (
          <PublicRows aria-label={t("grant.title")}>
            {grant.documents.map((doc) => (
              <PublicDocumentRow
                key={doc.id}
                icon={doc.downloadPath ? <FileText size={18} /> : <Lock size={18} />}
                action={doc.downloadPath ? (
                  <PublicDownload
                    href={doc.downloadPath}
                    fileName={doc.fileName}
                    onFetch={(href) => download(href, doc.title).finally(state.refresh)}
                    label={t("download")}
                    aria-label={t("downloadTitle", { title: doc.title })}
                  />
                ) : (
                  <Text color="secondary">{t("grant.after")}</Text>
                )}
              >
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
              </PublicDocumentRow>
            ))}
          </PublicRows>
        )}
      </PublicSection>
    </PublicTrustCenterFrame>
  );
}
