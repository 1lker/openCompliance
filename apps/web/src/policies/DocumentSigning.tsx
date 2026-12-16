import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { InlineRow, ListRow, Region, Rows, TightStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { triggerBlobDownload } from "./transport";

type Document = components["schemas"]["SignatureDocument"];
type Task = components["schemas"]["SignatureTask"];
const requests = "/api/document-signatures";

async function request<T>(path: string, options: RequestInit): Promise<T> {
  const response = await fetch(path, { ...options, cache: "no-store", signal: withRequestTimeout(options.signal ?? undefined) });
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  return response.json();
}

export function SignatureActions({ access, id, signed, onRefresh }: {
  access: WorkspaceAccess;
  id: string;
  signed: boolean;
  onRefresh: () => void;
}) {
  const [name, setName] = useState("");
  const [consent, setConsent] = useState(false);
  const toast = useActionToast();
  const path = `${requests}/${encodeURIComponent(id)}`;
  function act(signature?: { fullName: string; consent: boolean }) {
    return request<Document>(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...signature }),
    });
  }
  const view = useMutation({
    mutationFn: () => act(),
    onError: () => toast.failed("Could not open this request. Refresh to check whether it is still available."),
  });
  const sign = useMutation({
    mutationFn: () => act({ fullName: name.trim(), consent }),
    onSuccess: () => {
      view.reset();
      toast.done("Signature recorded.");
      onRefresh();
    },
  });
  const download = useMutation({
    mutationFn: async (file: "signed" | "certificate") => {
      const response = await fetch(`${path}/${file}`, { cache: "no-store", signal: withRequestTimeout() });
      if (!response.ok) throw await readApiError(response, { includePayload: true });
      triggerBlobDownload(await response.blob(), `${file}-${id}.pdf`);
    },
    onError: () => toast.failed("Could not download the PDF. Try again."),
  });
  if (signed) return (
    <InlineRow>
      <Button variant="ghost" icon={<Icon icon="oc:download" />} label="Signed PDF" onClick={() => download.mutate("signed")} />
      <Button variant="ghost" icon={<Icon icon="oc:download" />} label="Certificate" onClick={() => download.mutate("certificate")} />
    </InlineRow>
  );
  const doc = view.data;
  return (
    <>
      <Button variant="secondary" label="Review and sign" isLoading={view.isPending}
        onClick={() => { setName(""); setConsent(false); sign.reset(); view.mutate(); }} />
      {doc && (
        <FormDrawer size="wide" title={doc.title} subtitle={`Revision ${doc.revision}`}
          submitLabel="Sign revision" isSubmitting={sign.isPending} onSubmit={() => sign.mutate()}
          isDirty={Boolean(name || consent)} onClose={() => view.reset()}
          error={sign.isError ? "Could not confirm the signature. Reload the request before trying again." : undefined}
          disabledReason={!/\p{L}/u.test(name) ? "Enter your full name." : Array.from(name.trim()).length > 160
            ? "Use at most 160 characters." : !consent ? "Confirm your consent to sign." : undefined}>
          <FormSection title="Document">
            <MarkdownText text={doc.content} />
          </FormSection>
          <FormSection title="Signature">
          <TextInput label="Full name" value={name} onChange={setName} isDisabled={sign.isPending} />
          <CheckboxInput label="I agree to sign this revision electronically." value={consent} onChange={setConsent}
            description="Your name and the times you viewed, consented and signed will appear on the completion certificate."
            isDisabled={sign.isPending} />
          </FormSection>
        </FormDrawer>
      )}
    </>
  );
}

export function SignatureInbox({ access, children, empty }: {
  access: WorkspaceAccess;
  children: ReactNode;
  empty: boolean;
}) {
  const [completed, setCompleted] = useState<Task>();
  const tasks = useQuery({
    queryKey: ["document-signatures", ...sessionScopeKey(access)],
    queryFn: ({ signal }) => request<Task[]>(requests, { signal }),
  });
  const pending = tasks.data?.filter((task) => task.id !== completed?.id);
  return (
    <>
      {tasks.isError && <Banner status="error" title="Could not load signature requests." />}
      {pending?.length ? (
        <Region level={2} title="Awaiting your signature">
          <Rows kind="records" aria-label="Signature requests">
            {pending.map((task) => (
              <ListRow key={task.id} title={
                <InlineRow justify="between">
                  <TightStack>
                    <Text weight="semibold">{task.title}</Text>
                    <Text type="supporting" color="secondary">Revision {task.revision}</Text>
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
        <Region level={2} title="Signature recorded">
          <InlineRow justify="between">
            <TightStack>
              <Text weight="semibold">{completed.title}</Text>
              <Text type="supporting" color="secondary">Revision {completed.revision}</Text>
            </TightStack>
            <SignatureActions access={access} id={completed.id} signed onRefresh={() => undefined} />
          </InlineRow>
        </Region>
      )}
      {(!empty || (!pending?.length && !completed)) && children}
    </>
  );
}
