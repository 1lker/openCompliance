import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import { isServerBusyError } from "../shared/apiError";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { missingCharactersRefusal } from "../pdf-characters/missingCharacters";
import { REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { LifecycleText, type LifecycleState } from "../ui/status/LifecycleText";
import { listSignatureRequests, postSignature, signatureFile, signatureKeys, type SigningRequest } from "./signatureTransport";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Person } from "../ui/Person";
import { EmptyState } from "../ui/states/EmptyState";
import { useActionToast } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { Actions, ContentStack, InlineFacts, InlineRow, ListRow, PageFailure, RecordPages, Region, Rows, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { STALE_TIME } from "../shared/queryTiming";
import { saveBlob } from "../shared/download";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { fileScanRefusal } from "../shared/fileScan";

type Policy = { id: string; revision: number; title: string };
type Props = {
  personal?: boolean;
  access: WorkspaceAccess;
  policy?: Policy;
  onAuthFailure?: (error?: ApiError) => void;
  /** False while the page around the list already says that signature requests could not be loaded. */
  isFailureShown?: boolean;
  /** Told whether this section is on the page. */
  onShownChange?: (shown: boolean) => void;
};
const roles = ["operator", "participant", "reviewer", "tester"] as const;

function encode(file: File) {
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(",")[1] ?? "");
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

function RequestDrawer({ access, policy, onAuthFailure, close, refresh }: Props & { close: () => void; refresh: () => void }) {
  const { t } = useTranslation("policies-risks-checks");
  const [signers, setSigners] = useState([""]);
  const [title, setTitle] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const toast = useActionToast();
  const create = useMutation({
    mutationFn: async () => postSignature(access, "new", {
      signers, ...(policy ? { policyId: policy.id, revision: policy.revision } : { title, agreement: file && await encode(file) }),
    }),
    onSuccess: () => { toast.done(t("seals.sent")); refresh(); close(); },
  });
  const tooBig = file && file.size > 6 * 1024 * 1024;
  const incomplete = signers.includes("");
  const { showMissing, missingStatus } = useMissingInput<string>(!policy && !title.trim() ? ["title", t("seals.missing")]
    : !policy && !file ? ["file", t("seals.missing")]
      : tooBig ? ["file", t("seals.size")]
        : incomplete ? [`signer-${signers.indexOf("")}`, t("seals.pick")] : null);
  return (
    <FormDrawer title={t("seals.request")} cancelLabel={t("policies.cancel")} submitLabel={t("seals.send")}
      isDirty={Boolean(title || file || signers.some(Boolean))} onClose={close} onSubmit={() => create.mutate()}
      isSubmitting={create.isPending} onMissing={showMissing}
      error={create.isError ? missingCharactersRefusal(create.error) ?? fileScanRefusal(create.error) ?? t(isServerBusyError(create.error) ? "seals.serverBusy" : create.error instanceof ApiError && create.error.status === 503 ? "seals.unavailable" : policy ? "seals.createFailed" : "seals.uploadFailed") : undefined}>
      <FormSection title={t("document")}>
        {policy ? <TightStack>
          <Text weight="semibold">{policy.title}</Text>
          <Text color="secondary">{t("policies.numberedRevision", { value: policy.revision })}</Text>
        </TightStack> : <>
          <TextInput label={t("seals.title")} status={missingStatus("title")} value={title} onChange={setTitle} isDisabled={create.isPending} />
          <FileInput label={t("seals.pdf")} status={missingStatus("file")} value={file} accept=".pdf,application/pdf" labelTooltip={t("seals.limits")}
            isDisabled={create.isPending} onChange={(next) => { create.reset(); setFile(Array.isArray(next) ? next[0] ?? null : next); }} />
        </>}
      </FormSection>
      <FormSection title={t("seals.signers")}>
        {signers.map((value, index) => (
          <TightStack key={index}>
            <PersonPicker access={access} roles={roles} onAuthFailure={(error) => onAuthFailure?.(error)} isDisabled={create.isPending}
              label={t("seals.signer", { number: index + 1 })} status={missingStatus(`signer-${index}`)} value={value}
              disabledMemberReason={(id) => value !== id && signers.includes(id) ? t("policies.alreadyAssigned") : undefined}
              onChange={(id) => setSigners((current) => current.map((item, i) => index === i ? id : item))} />
            {signers.length > 1 && <Button variant="ghost" label={t("policies.remove")} isDisabled={create.isPending}
              onClick={() => setSigners(signers.filter((_, i) => index !== i))} />}
          </TightStack>
        ))}
        {signers.length < 20 && <Button variant="ghost" icon={<Icon icon="oc:add" />} label={t("seals.add")}
          isDisabled={incomplete || create.isPending} onClick={() => setSigners([...signers, ""])} />}
        <Text color="secondary" type="supporting">{t("seals.explain")}</Text>
      </FormSection>
    </FormDrawer>
  );
}

type RowProps = { access: WorkspaceAccess; item: SigningRequest; refresh: () => void };

function ReviewDrawer({ access, item, refresh, close }: RowProps & { close: () => void }) {
  const { t } = useTranslation("policies-risks-checks");
  const [name, setName] = useState("");
  const [blocked, setBlocked] = useState(false);
  const [opened, setOpened] = useState(false);
  const [consent, setConsent] = useState(false);
  const toast = useActionToast();
  const preview = useQuery({
    queryKey: signatureKeys.source(access, item),
    gcTime: 0, staleTime: STALE_TIME.never, retry: false,
    queryFn: async ({ signal }) => {
      const blob = await signatureFile(item.id, "source", signal);
      const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
      const hash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
      if (hash !== item.sourceHash) throw new Error("digest_mismatch");
      return { blob, hash };
    },
  });
  const [url, setUrl] = useState("");
  useEffect(() => {
    if (!preview.data) return;
    const objectUrl = URL.createObjectURL(preview.data.blob);
    setUrl(objectUrl);
    return () => URL.revokeObjectURL(objectUrl);
  }, [preview.data]);
  const sign = useMutation({
    mutationFn: () => postSignature(access, item.id, { action: "sign", fullName: name.trim(), sourceHash: preview.data?.hash, consent }),
    onSuccess: () => { toast.done(t("policies.signatureRecordedToast")); refresh(); close(); },
  });
  const { showMissing, missingStatus } = useMissingInput(!/\p{L}/u.test(name) ? ["name", t("policies.enterYourFullName")]
    : Array.from(name.trim()).length > TITLE_MAX ? ["name", t("policies.signatureLimit", { limit: TITLE_MAX })]
      : !consent ? ["consent", t("policies.confirmYourConsentToSign")] : null);
  return (
    <FormDrawer title={t("policies.reviewAndSign")} size="wide" cancelLabel={t("policies.cancel")} submitLabel={t("seals.sign")}
      isSubmitting={sign.isPending} isDirty={Boolean(name || consent)} onClose={close} onSubmit={() => sign.mutate()}
      onMissing={showMissing} disabledReason={!opened || !url ? t("seals.openFirst") : undefined} error={blocked ? t("seals.blocked") : preview.isError ? t("seals.previewFailed") : sign.isError ? missingCharactersRefusal(sign.error, name) ?? t(isServerBusyError(sign.error) ? "seals.serverBusy" : "policies.signatureNotConfirmed") : undefined}>
      <FormSection title={t("document")}>
        <Text weight="semibold">{item.title}</Text>
        <InlineRow>
          <Text color="secondary">{t("seals.hash")}</Text>
          <Identifier label={t("seals.hash")} value={item.sourceHash} />
        </InlineRow>
        <Actions>
          <Button variant="secondary" label={t("seals.open")} isDisabled={!url} isLoading={preview.isPending}
            onClick={() => {
              const tab = window.open("about:blank", "_blank");
              setBlocked(!tab);
              if (!tab) return;
              tab.opener = null;
              tab.location.replace(url);
              setOpened(true);
            }} />
        </Actions>
      </FormSection>
      <FormSection title={t("signature")}>
        <TextInput label={t("policies.fullName")} status={missingStatus("name")} value={name} onChange={setName} isDisabled={sign.isPending || !opened} />
        <CheckboxInput label={t("seals.consent")} status={missingStatus("consent")} description={t("seals.record")} value={consent}
          onChange={setConsent} isDisabled={sign.isPending || !opened} />
      </FormSection>
    </FormDrawer>
  );
}

function RequestRow({ access, item, refresh }: RowProps) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const [dialog, setDialog] = useState<"sign" | "cancel" | "refuse">();
  const decide = useMutation({
    mutationFn: () => postSignature(access, item.id, { action: dialog ?? "" }),
    onSuccess: () => { setDialog(undefined); refresh(); },
  });
  const download = useMutation({
    mutationFn: async (file: "signed" | "proof") => {
      const blob = await signatureFile(item.id, file);
      saveBlob(blob, file === "signed" ? "signed.pdf" : "proof.json");
    },
    onError: () => toast.failed(t("seals.downloadFailed")),
  });
  const mine = item.state === "pending" && item.signers.some((s) => s.person.id === access.memberId && !s.signedAt);
  const refuse = dialog === "refuse";
  const end = (action: "refuse" | "cancel") => { decide.reset(); setDialog(action); };
  return (
    <ListRow title={<ContentStack>
      <InlineRow justify="between">
        <TightStack>
          <Text weight="semibold">{item.title}</Text>
          <InlineFacts items={[
            item.revision && t("policies.numberedRevision", { value: item.revision }),
            <DateText key="requested" value={item.requestedAt} withTime />,
          ]} />
        </TightStack>
        <LifecycleText kind="signature_request" state={item.state as LifecycleState<"signature_request">} />
      </InlineRow>
      <InlineRow>
        {item.signers.map((s) => <Person key={s.person.id} person={s.person}
          secondary={s.signedAt ? <InlineFacts items={[t("policies.signed"), <DateText key="signed" value={s.signedAt} withTime />]} /> : <LifecycleText kind="signature_recipient" state={item.state === "pending" ? "waiting" : "unsigned"} size="supporting" />} />)}
      </InlineRow>
      <InlineRow>
        {mine && <>
          <Button variant="secondary" label={t("policies.reviewAndSign")} onClick={() => setDialog("sign")} />
          <Button variant="ghost" label={t("seals.refuse")} onClick={() => end("refuse")} />
        </>}
        {item.canCancel && <Button variant="ghost" label={t("seals.cancel")} onClick={() => end("cancel")} />}
        {item.state === "completed" && <>
          <Button variant="secondary" icon={<Icon icon="oc:download" />} label={t("policies.signedPDF")} onClick={() => download.mutate("signed")} />
          <Button variant="ghost" label={t("seals.proof")} onClick={() => download.mutate("proof")} />
        </>}
      </InlineRow>
      {dialog === "sign" && <ReviewDrawer access={access} item={item} refresh={refresh} close={() => setDialog(undefined)} />}
      {(refuse || dialog === "cancel") && <ConfirmDialog title={t(refuse ? "seals.refuse" : "seals.cancel")}
        description={t("seals.end")} actionLabel={t(refuse ? "seals.refuse" : "seals.cancel")} cancelIsBack cancelLabel={t("seals.back")}
        isBusy={decide.isPending} onClose={() => setDialog(undefined)} onConfirm={() => decide.mutate()}
        error={decide.isError ? t("seals.actionFailed") : undefined} />}
    </ContentStack>} />
  );
}

export function SignatureRequests(props: Props) {
  const { access, policy, onAuthFailure, isFailureShown = true, onShownChange } = props;
  const { t } = useTranslation("policies-risks-checks");
  const [creating, setCreating] = useState(false);
  const client = useQueryClient();
  const policyId = policy?.id;
  const personal = Boolean(props.personal);
  const key = useMemo(() => signatureKeys.list(access, policyId, personal), [access, policyId, personal]);
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listSignatureRequests(access, policyId, personal, before, signal), [access, policyId, personal]);
  const list = usePagedRecordsQuery<SigningRequest>(key, read, (failure) =>
    onAuthFailure?.(failure instanceof ApiError ? failure : undefined), { numbered: true, serverOrder: true });
  const items = list.page?.items;
  const isShown = Boolean(onAuthFailure || items?.length || (list.status === "error" && isFailureShown) || list.pageNumber !== 1);
  useEffect(() => onShownChange?.(isShown), [isShown, onShownChange]);
  if (!isShown) return null;
  const refresh = (id?: string | null) => {
    // A decision can move a request across the pending/closed page boundary.
    for (const queryKey of [signatureKeys.list(access), signatureKeys.list(access, undefined, true),
      ...(id ? [signatureKeys.list(access, id)] : [])]) {
      void client.invalidateQueries({ queryKey, exact: true });
    }
  };
  return (
    <Region title={t("policies.signatureRequests")} actions={onAuthFailure &&
      (policy
        ? <IconButton variant="ghost" icon={<Icon icon="oc:add" />} label={t("seals.request")} tooltip={t("seals.request")} onClick={() => setCreating(true)} />
        : <Button variant="secondary" label={t("seals.agreement")} onClick={() => setCreating(true)} />)}>
      {list.status === "error" && isFailureShown && <PageFailure kind="load" title={t("policies.couldNotLoadSignatureRequests")}
        onRetry={() => list.load()} isRetrying={list.busy} />}
      {items?.length ?
        <Rows kind="records" aria-label={t("policies.signatureRequests")}>
          {items.map((item) => <RequestRow key={item.id} access={access} item={item} refresh={() => refresh(item.policyId)} />)}
        </Rows> : list.status === "ready" && !policy && <EmptyState variant="first-use">{t("seals.empty")}</EmptyState>}
      {(list.pageNumber > 1 || list.hasNext) && <RecordPages label={t("seals.pages")} page={list.pageNumber}
        pageSize={REGISTER_PAGE_SIZE} itemCount={items?.length ?? 0} hasMore={list.hasNext}
        isDisabled={list.busy} onChange={list.goTo}
        failure={list.pageFailed ? { title: t("policies.couldNotLoadSignatureRequests"), onRetry: list.retryPage } : undefined} />}
      {creating && <RequestDrawer {...props} close={() => setCreating(false)} refresh={() => { list.goTo(1); refresh(policyId); }} />}
    </Region>
  );
}
