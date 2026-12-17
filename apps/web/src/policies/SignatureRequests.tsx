import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Person } from "../ui/Person";
import { useActionToast } from "../ui/feedback";
import { FormSection } from "../ui/forms/FormSection";
import { ContentStack, InlineRow, ListRow, Region, Rows, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { triggerBlobDownload } from "./transport";

type SigningRequest = components["schemas"]["SigningRequest"];
type Policy = { id: string; revision: number; title: string };
type Props = { personal?: boolean; access: WorkspaceAccess; policy?: Policy; onAuthFailure?: (error?: ApiError) => void };
const endpoint = "/api/signature-requests";
const roles = ["operator", "participant", "reviewer", "tester"] as const;

async function fetchRequest(path: string, options?: RequestInit) {
  const response = await fetch(endpoint + path, {
    ...options, cache: "no-store", signal: withRequestTimeout(options?.signal ?? undefined),
  });
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  return response;
}

function post(access: WorkspaceAccess, id: string, input: object) {
  return fetchRequest("/" + id, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
  });
}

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
    mutationFn: async () => post(access, "new", {
      signers, ...(policy ? { policyId: policy.id, revision: policy.revision } : { title, agreement: file && await encode(file) }),
    }),
    onSuccess: () => { toast.done(t("seals.sent")); refresh(); close(); },
  });
  const tooBig = file && file.size > 6 * 1024 * 1024;
  const missing = !policy && (!title.trim() || !file);
  const incomplete = signers.includes("");
  return (
    <FormDrawer title={t("seals.request")} cancelLabel={t("policies.cancel")} submitLabel={t("seals.send")}
      isDirty={Boolean(title || file || signers.some(Boolean))} onClose={close} onSubmit={() => create.mutate()}
      isSubmitting={create.isPending} disabledReason={tooBig ? t("seals.size") : missing ? t("seals.missing") : incomplete ? t("seals.pick") : undefined}
      error={create.isError ? t(create.error instanceof ApiError && create.error.status === 503 ? "seals.unavailable" : policy ? "seals.createFailed" : "seals.uploadFailed") : undefined}>
      <FormSection title={t("document")}>
        {policy ? <TightStack>
          <Text weight="semibold">{policy.title}</Text>
          <Text color="secondary">{t("policies.numberedRevision", { value: policy.revision })}</Text>
        </TightStack> : <>
          <TextInput label={t("seals.title")} value={title} onChange={setTitle} isDisabled={create.isPending} />
          <FileInput label={t("seals.pdf")} value={file} accept=".pdf,application/pdf" description={t("seals.limits")}
            isDisabled={create.isPending} onChange={(next) => { create.reset(); setFile(Array.isArray(next) ? next[0] ?? null : next); }} />
        </>}
      </FormSection>
      <FormSection title={t("seals.signers")}>
        {signers.map((value, index) => (
          <TightStack key={index}>
            <PersonPicker access={access} roles={roles} onAuthFailure={(error) => onAuthFailure?.(error)} isDisabled={create.isPending}
              label={t("seals.signer", { number: index + 1 })} value={value}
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
    queryKey: ["signature-source", ...sessionScopeKey(access), item.id, item.sourceHash],
    gcTime: 0, staleTime: Infinity, retry: false,
    queryFn: async ({ signal }) => {
      const blob = await (await fetchRequest("/" + item.id + "/source", { signal })).blob();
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
    mutationFn: () => post(access, item.id, { action: "sign", fullName: name.trim(), sourceHash: preview.data?.hash, consent }),
    onSuccess: () => { toast.done(t("policies.signatureRecordedToast")); refresh(); close(); },
  });
  const reason = !opened || !url ? t("seals.openFirst") : !/\p{L}/u.test(name) ? t("policies.enterYourFullName")
    : Array.from(name.trim()).length > 160 ? t("policies.signatureLimit", { limit: 160 }) : !consent ? t("policies.confirmYourConsentToSign") : undefined;
  return (
    <FormDrawer title={t("policies.reviewAndSign")} size="wide" cancelLabel={t("policies.cancel")} submitLabel={t("seals.sign")}
      isSubmitting={sign.isPending} isDirty={Boolean(name || consent)} onClose={close} onSubmit={() => sign.mutate()}
      disabledReason={reason} error={blocked ? t("seals.blocked") : preview.isError ? t("seals.previewFailed") : sign.isError ? t("policies.signatureNotConfirmed") : undefined}>
      <FormSection title={t("document")}>
        <Text weight="semibold">{item.title}</Text>
        <InlineRow>
          <Text color="secondary">{t("seals.hash")}</Text>
          <Identifier label={t("seals.hash")} value={item.sourceHash} />
        </InlineRow>
        <Button variant="secondary" label={t("seals.open")} isDisabled={!url} isLoading={preview.isPending}
          onClick={() => {
            const tab = window.open("about:blank", "_blank");
            setBlocked(!tab);
            if (!tab) return;
            tab.opener = null;
            tab.location.replace(url);
            setOpened(true);
          }} />
      </FormSection>
      <FormSection title={t("signature")}>
        <TextInput label={t("policies.fullName")} value={name} onChange={setName} isDisabled={sign.isPending || !opened} />
        <CheckboxInput label={t("seals.consent")} description={t("seals.record")} value={consent}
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
    mutationFn: () => post(access, item.id, { action: dialog }),
    onSuccess: () => { setDialog(undefined); refresh(); },
  });
  const download = useMutation({
    mutationFn: async (file: "signed" | "proof") => {
      const response = await fetchRequest("/" + item.id + "/" + file);
      triggerBlobDownload(await response.blob(), file === "signed" ? "signed.pdf" : "proof.json");
    },
    onError: () => toast.failed(t("seals.downloadFailed")),
  });
  const mine = item.state === "pending" && item.signers.some((s) => s.person.id === access.memberId && !s.signedAt);
  const states = { pending: t("seals.pending"), cancelled: t("seals.cancelled"), refused: t("seals.refused"), completed: t("seals.completed") };
  const refuse = dialog === "refuse";
  const end = (action: "refuse" | "cancel") => { decide.reset(); setDialog(action); };
  return (
    <ListRow title={<ContentStack>
      <InlineRow justify="between">
        <TightStack>
          <Text weight="semibold">{item.title}</Text>
          <InlineRow>
            {item.revision && <Text color="secondary">{t("policies.numberedRevision", { value: item.revision })}</Text>}
            <DateText value={item.requestedAt} withTime />
          </InlineRow>
        </TightStack>
        <Text weight="semibold">{states[item.state as keyof typeof states]}</Text>
      </InlineRow>
      <InlineRow>
        {item.signers.map((s) => <Person key={s.person.id} person={s.person}
          secondary={s.signedAt ? <DateText value={s.signedAt} withTime /> : item.state === "pending" ? t("policies.awaitingSignature") : t("seals.unsigned")} />)}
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
        description={t("seals.end")} actionLabel={t(refuse ? "seals.refuse" : "seals.cancel")} cancelLabel={t("seals.back")}
        isBusy={decide.isPending} onClose={() => setDialog(undefined)} onConfirm={() => decide.mutate()}
        error={decide.isError ? t("seals.actionFailed") : undefined} />}
    </ContentStack>} />
  );
}

export function SignatureRequests(props: Props) {
  const { access, policy, onAuthFailure } = props;
  const { t } = useTranslation("policies-risks-checks");
  const [creating, setCreating] = useState(false);
  const list = useQuery({
    queryKey: ["signature-requests", ...sessionScopeKey(access)],
    queryFn: async ({ signal }): Promise<SigningRequest[]> => (await fetchRequest("", { signal })).json(),
  });
  const items = list.data?.filter((item) => {
    if (props.personal) return item.signers.some((signer) => signer.person.id === access.memberId)
      && (item.state === "pending" || item.state === "completed");
    return !policy || item.policyId === policy.id;
  });
  if (!onAuthFailure && !items?.length && !list.isError) return null;
  const refresh = () => { void list.refetch(); };
  return (
    <Region title={t("policies.signatureRequests")} actions={onAuthFailure &&
      <Button variant="secondary" label={t(policy ? "seals.request" : "seals.agreement")} onClick={() => setCreating(true)} />}>
      {list.isError ? <Banner status="error" title={t("policies.couldNotLoadSignatureRequests")} /> : items?.length ?
        <Rows kind="records" aria-label={t("policies.signatureRequests")}>
          {items.map((item) => <RequestRow key={item.id} access={access} item={item} refresh={refresh} />)}
        </Rows> : !list.isLoading && <Text color="secondary">{t(policy ? "seals.emptyPolicy" : "seals.empty")}</Text>}
      {creating && <RequestDrawer {...props} close={() => setCreating(false)} refresh={refresh} />}
    </Region>
  );
}
