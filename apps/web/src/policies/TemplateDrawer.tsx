import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { newRequestId } from "../framework-packs/transport";
import { bounded } from "../program-scope/useScopeRecords";
import type { StarterLibrary } from "../starter-controls/transport";
import { Mark } from "../ui/marks/Mark";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { linkPolicyControls } from "./linksTransport";
import { invalidateLinkReads } from "./queries";
import { planTemplate, type SkippedControl } from "./templatePlan";
import type { PolicyTemplate } from "./templatesTransport";
import { normalizePolicyDraft, writePolicy, type PolicyRevision } from "./transport";

/** A list read through the query cache, as the drawer needs it. */
export type TemplateRead<T> = { data: T | undefined; status: string; refetch: () => void };

/** The draft a template created, and the controls it names that the draft is not linked to. */
export type TemplateDraft = { revision: PolicyRevision; template: PolicyTemplate; notLinked: SkippedControl[] };

/**
 * Starts a policy from a starter template: an ordinary draft with the template's text, linked to the adopted
 * starter controls the template names. The draft can be saved with placeholders; the server refuses to submit it
 * while one is left.
 */
export default function TemplateDrawer({ access, isOpen, initialId, templates, library, onClose, onCreated, onScopeFailure }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  /** The template chosen when the drawer opens. */
  initialId?: string;
  templates: TemplateRead<PolicyTemplate[]>;
  library: TemplateRead<StarterLibrary>;
  onClose: () => void;
  onCreated: (draft: TemplateDraft) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const queryClient = useQueryClient();
  const [chosen, setChosen] = useState<string>();
  const [error, setError] = useState("");
  const request = useRef<{ key: string; create: string; link: string } | undefined>(undefined);
  const saved = useRef<PolicyRevision | undefined>(undefined);
  const lifetime = useRef<AbortController | null>(null);

  const create = useMutation({
    mutationFn: async ({ template, controlIds, ids, signal }: {
      template: PolicyTemplate; controlIds: string[]; ids: { create: string; link: string }; signal: AbortSignal;
    }) => {
      const draft = normalizePolicyDraft(template.title, template.content);
      if (!draft) throw new Error("The template cannot be saved as a policy");
      const revision = await writePolicy(access, { kind: "create", draft }, ids.create, signal);
      saved.current = revision;
      const links = controlIds.length > 0 ? await linkPolicyControls(access, revision.policyId, controlIds, ids.link, signal) : [];
      return { revision, links };
    },
    onSuccess: ({ revision, links }) => invalidateLinkReads(queryClient, access, revision.policyId, links),
  });

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setChosen(initialId);
    setError("");
    request.current = undefined;
    saved.current = undefined;
    create.reset();
    return () => controller.abort();
  }, [isOpen]);

  const failed = (read: TemplateRead<unknown>) => read.status === "error" || read.status === "unavailable";
  const template = templates.data?.find(({ id }) => id === chosen);
  const plan = template && library.data ? planTemplate(template, library.data) : undefined;
  const options = (templates.data ?? []).map(({ id, title }) => ({ value: id, label: title }));
  const missing = !template ? "Choose a template."
    : !plan ? (failed(library) ? "The controls could not be loaded." : "Loading the controls.") : "";

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !template || !plan || create.isPending) return;
    const controlIds = plan.links.map((link) => link.controlId);
    const key = `${template.id}:${controlIds.join(",")}`;
    if (request.current?.key !== key) request.current = { key, create: newRequestId(), link: newRequestId() };
    setError("");
    try {
      const { revision } = await create.mutateAsync({ template, controlIds, ids: request.current, signal: bounded(signal) });
      request.current = undefined;
      saved.current = undefined;
      onCreated({ revision, template, notLinked: plan.skipped });
    } catch (failure) {
      if (signal.aborted || onScopeFailure(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") {
        request.current = undefined;
        setError("This request conflicts with a saved operation. Choose the template again.");
      } else if (saved.current) {
        setError("The draft was saved, but it could not be linked to its controls. Try again to finish linking it.");
      } else {
        setError("Could not create the draft. Try again.");
      }
    }
  }

  return (
    <FormDrawer isOpen={isOpen} title="Start from a template" size="wide" isDirty={chosen !== initialId}
      subtitle="Creates a draft you can edit. Nothing is in force until it is approved."
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Create draft" isSubmitting={create.isPending}
      disabledReason={missing || undefined} error={error || undefined}>
      {(failed(templates) || failed(library)) && (
        <Banner status="error" role="alert" collapsible={false}
          title={failed(templates) ? "Could not load the templates." : "Could not load the controls."}
          endContent={<Button label="Retry" variant="secondary" onClick={() => {
            if (failed(templates)) templates.refetch();
            if (failed(library)) library.refetch();
          }} />} />
      )}
      <Selector label="Template" options={options} value={chosen} onChange={(value) => setChosen(value ?? undefined)}
        hasSearch searchPlaceholder="Search templates by title" isDisabled={create.isPending || !templates.data}
        isLoading={!templates.data && !failed(templates)}
        placeholder={templates.data ? "Choose a template" : "Loading templates"} emptyText="No templates match." width="100%" />
      {template && plan && <TemplateSummary template={template} plan={plan} />}
    </FormDrawer>
  );
}

function TemplateSummary({ template, plan }: { template: PolicyTemplate; plan: ReturnType<typeof planTemplate> }) {
  const count = template.placeholders.length;
  return (
    <VStack gap={4}>
      <Text as="p" dir="auto">{template.purpose}</Text>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Placeholders to fill in">
          <VStack gap={1}>
            <Text as="span">{count}</Text>
            <Text as="span" type="supporting" color="secondary">
              The draft can be saved with them. It cannot be submitted for review until each one is replaced.
            </Text>
          </VStack>
        </MetadataListItem>
        <MetadataListItem label="Active frameworks">
          {plan.frameworks.length === 0 ? (
            <Text as="span" color="secondary">No active framework lists this policy.</Text>
          ) : (
            <VStack gap={2}>
              {plan.frameworks.map((served) => (
                <VStack key={`${served.framework}/${served.edition}`} gap={1}>
                  <Mark kind="framework" id={served.framework}><Text as="span">{served.name}</Text></Mark>
                  <Text as="span" type="supporting" color="secondary">{served.codes.join(", ")}</Text>
                </VStack>
              ))}
            </VStack>
          )}
        </MetadataListItem>
        <MetadataListItem label="Linked to">
          {plan.links.length === 0 ? (
            <Text as="span" color="secondary">None of its controls are added yet.</Text>
          ) : (
            <List aria-label="Controls the draft is linked to">
              {plan.links.map((link) => <ListItem key={link.controlId} label={<Text dir="auto">{link.title}</Text>} />)}
            </List>
          )}
        </MetadataListItem>
        {plan.skipped.length > 0 && (
          <MetadataListItem label="Not linked">
            <VStack gap={2}>
              <Text as="span" type="supporting" color="secondary">
                These controls are not added yet. Add them, then link the policy to them.
              </Text>
              <List aria-label="Controls the draft is not linked to">
                {plan.skipped.map((skipped) => <ListItem key={skipped.entryId} label={<Text dir="auto">{skipped.title}</Text>} />)}
              </List>
            </VStack>
          </MetadataListItem>
        )}
      </MetadataList>
    </VStack>
  );
}
