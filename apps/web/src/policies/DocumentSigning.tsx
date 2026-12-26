import { SignatureRequests } from "./SignatureRequests";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { missingCharactersRefusal } from "../pdf-characters/missingCharacters";
import { sessionScopeKey } from "../shared/access";
import { isServerBusyError, readApiError } from "../shared/apiError";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { InlineRow, ListRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { saveBlob } from "../shared/download";
import { useMissingInput } from "../ui/forms/useMissingInput";

type Document = components["schemas"]["SignatureDocument"];
type Task = components["schemas"]["SignatureTask"];
const SIGNATURE_NAME_LIMIT = 160;
const requests = "/api/document-signatures";

async function request<T>(path: string, options: RequestInit, timeoutMs?: number): Promise<T> {
  const response = await fetch(path, { ...options, cache: "no-store", signal: withRequestTimeout(options.signal ?? undefined, timeoutMs) });
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  return response.json();
}

export function SignatureActions({ access, id, signed, onRefresh }: {
  access: WorkspaceAccess;
  id: string;
  signed: boolean;
  onRefresh: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [name, setName] = useState("");
  const [consent, setConsent] = useState(false);
  const toast = useActionToast();
  const path = `${requests}/${encodeURIComponent(id)}`;
  function act(signature?: { fullName: string; consent: boolean }) {
    return request<Document>(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...signature }),
    }, signature && LARGE_DOWNLOAD_TIMEOUT_MS);
  }
  const view = useMutation({
    mutationFn: () => act(),
    onError: () => toast.failed(t("policies.signatureUnavailable")),
  });
  const sign = useMutation({
    mutationFn: () => act({ fullName: name.trim(), consent }),
    onSuccess: () => {
      view.reset();
      toast.done(t("policies.signatureRecordedToast"));
      onRefresh();
    },
  });
  const download = useMutation({
    mutationFn: async (file: "signed" | "certificate") => {
      const response = await fetch(`${path}/${file}`, { cache: "no-store", signal: withRequestTimeout() });
      if (!response.ok) throw await readApiError(response, { includePayload: true });
      saveBlob(await response.blob(), `${file}-${id}.pdf`);
    },
    onError: () => toast.failed(t("policies.couldNotDownloadThePDFTryAgain")),
  });
  const { showMissing, missingStatus } = useMissingInput(!/\p{L}/u.test(name) ? ["name", t("policies.enterYourFullName")]
    : Array.from(name.trim()).length > SIGNATURE_NAME_LIMIT ? ["name", t("policies.signatureLimit", { limit: formatInlineCount(SIGNATURE_NAME_LIMIT) })]
      : !consent ? ["consent", t("policies.confirmYourConsentToSign")] : null, view.data);
  if (signed) return (
    <InlineRow>
      <Button variant="ghost" icon={<Icon icon="oc:download" />} label={t("policies.signedPDF")} onClick={() => download.mutate("signed")} />
      <Button variant="ghost" icon={<Icon icon="oc:download" />} label={t("policies.certificate")} onClick={() => download.mutate("certificate")} />
    </InlineRow>
  );
  const doc = view.data;
  return (
    <>
      <Button variant="secondary" label={t("policies.reviewAndSign")} isLoading={view.isPending}
        onClick={() => { setName(""); setConsent(false); sign.reset(); view.mutate(); }} />
      {doc && (
        <FormDrawer size="wide" title={doc.title} subtitle={t("policies.numberedRevision", { value: formatInlineCount(doc.revision) })}
          submitLabel={t("policies.signRevision")} isSubmitting={sign.isPending} onSubmit={() => sign.mutate()}
          isDirty={Boolean(name || consent)} onClose={() => view.reset()}
          error={sign.isError ? missingCharactersRefusal(sign.error, name) ?? t(isServerBusyError(sign.error) ? "seals.serverBusy" : "policies.signatureNotConfirmed") : undefined}
          onMissing={showMissing}>
          <FormSection title={t("document")}>
            <MarkdownText text={doc.content} pictures={doc.pictures} />
          </FormSection>
          <FormSection title={t("signature")}>
          <TextInput label={t("policies.fullName")} status={missingStatus("name")} value={name} onChange={setName} isDisabled={sign.isPending} />
          <CheckboxInput label={t("policies.iAgreeToSignThisRevisionElectronically")} status={missingStatus("consent")} value={consent} onChange={setConsent}
            description={t("policies.certificateHint")}
            isDisabled={sign.isPending} />
          </FormSection>
        </FormDrawer>
      )}
    </>
  );
}

export function SignatureInbox({ access, children, empty }: {
  access: WorkspaceAccess;
  /** The page's own list, told whether a section with a title of its own stands above it. */
  children: (isBelowSection: boolean) => ReactNode;
  empty: boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const [completed, setCompleted] = useState<Task>();
  const [requestsShown, setRequestsShown] = useState(false);
  const tasks = useQuery({
    queryKey: ["document-signatures", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => request<Task[]>(requests, { signal }),
  });
  const pending = tasks.data?.filter((task) => task.id !== completed?.id);
  return (
    <>
      {tasks.isError && <PageFailure kind="load" title={t("policies.couldNotLoadSignatureRequests")}
        onRetry={() => void tasks.refetch()} isRetrying={tasks.isFetching} />}
      <SignatureRequests access={access} isFailureShown={!tasks.isError} onShownChange={setRequestsShown} />
      {pending?.length ? (
        <Region level={2} title={t("policies.awaitingYourSignature")}>
          <Rows kind="records" aria-label={t("policies.signatureRequests")}>
            {pending.map((task) => (
              <ListRow key={task.id} title={
                <InlineRow justify="between">
                  <TightStack>
                    <Text weight="semibold">{task.title}</Text>
                    <Text type="supporting" color="secondary">{t("policies.numberedRevision", { value: formatInlineCount(task.revision) })}</Text>
                  </TightStack>
                  <SignatureActions access={access} id={task.id} signed={false}
                    onRefresh={() => { setCompleted(task); void tasks.refetch(); }} />
                </InlineRow>
              } />
            ))}
          </Rows>
        </Region>
      ) : null}
      {completed && (
        <Region level={2} title={t("policies.signatureRecorded")}>
          <InlineRow justify="between">
            <TightStack>
              <Text weight="semibold">{completed.title}</Text>
              <Text type="supporting" color="secondary">{t("policies.numberedRevision", { value: formatInlineCount(completed.revision) })}</Text>
            </TightStack>
            <SignatureActions access={access} id={completed.id} signed onRefresh={() => undefined} />
          </InlineRow>
        </Region>
      )}
      {(!empty || (!pending?.length && !completed)) && children(Boolean(requestsShown || pending?.length || completed))}
    </>
  );
}
