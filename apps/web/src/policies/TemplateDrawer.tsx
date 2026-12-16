import { Collapsible } from "@astryxdesign/core/Collapsible";
import { ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import type { StarterLibrary } from "../starter-controls/transport";
import { ContentStack, Facts, PageFailure, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { MarkdownEditor } from "../ui/forms/MarkdownEditor";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { linkPolicyControls } from "./linksTransport";
import { invalidateLinkReads, invalidatePolicyData } from "./queries";
import {
  applyManualTemplateEdit,
  parsePlaceholderFields,
  renderTemplateText,
  type PlaceholderField,
} from "./templatePlaceholders";
import { planTemplate, type SkippedControl } from "./templatePlan";
import type { PolicyTemplate } from "./templatesTransport";
import { normalizePolicyDraft, writePolicy, type PolicyDraft, type PolicyRevision, type TemplateStart } from "./transport";

/** A list read through the query cache, as the drawer needs it. */
export type TemplateRead<T> = { data: T | undefined; status: string; refetch: () => void };

/** The draft a template created, and the controls it names that the draft is not linked to. */
export type TemplateDraft = {
  revision: PolicyRevision;
  template: PolicyTemplate;
  notLinked: SkippedControl[];
};

/**
 * One template's attempt to become a draft. The create request ID belongs to the exact draft text so a retry
 * replays the same draft even if controls changed; changing the draft text before saving rotates the create ID.
 */
type Attempt = {
  create: string;
  draftKey: string;
  link: string;
  controls: string;
  saved?: PolicyRevision;
  reported?: boolean;
};

/**
 * Starts a policy from a starter template: an ordinary draft whose placeholders and text can be edited before
 * Revision 1 is created, linked to the adopted starter controls the template names.
 */
export default function TemplateDrawer({ access, isOpen, initialId, templates, library, onClose, onCreated, onSaved, onScopeFailure }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  /** The template chosen when the drawer opens. */
  initialId?: string;
  templates: TemplateRead<PolicyTemplate[]>;
  library: TemplateRead<StarterLibrary>;
  onClose: () => void;
  onCreated: (draft: TemplateDraft) => void;
  /** A draft was saved that the drawer has not linked yet: the register must show it even if the drawer closes now. */
  onSaved: () => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const queryClient = useQueryClient();
  const [chosen, setChosen] = useState<string>();
  const [placeholderValues, setPlaceholderValues] = useState<Record<string, string>>({});
  const [baseTitle, setBaseTitle] = useState<string | null>(null);
  const [baseContent, setBaseContent] = useState<string | null>(null);
  const [error, setError] = useState("");
  const attempts = useRef(new Map<string, Attempt>());
  const lifetime = useRef<AbortController | null>(null);

  const create = useMutation({
    mutationFn: async ({ draft, template, controlIds, attempt, signal }: {
      draft: PolicyDraft; template: TemplateStart; controlIds: string[]; attempt: Attempt; signal: AbortSignal;
    }) => {
      const revision = await writePolicy(access, { kind: "create", draft, template }, attempt.create, signal);
      attempt.saved = revision;
      const links = controlIds.length > 0 ? await linkPolicyControls(access, revision.policyId, controlIds, attempt.link, signal) : [];
      return { revision, links };
    },
    onSuccess: ({ revision, links }) => {
      invalidatePolicyData(queryClient, access);
      return invalidateLinkReads(queryClient, access, revision.policyId, links, { cancelRefetch: false });
    },
  });

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setChosen(initialId);
    setPlaceholderValues({});
    setBaseTitle(null);
    setBaseContent(null);
    setError("");
    attempts.current = new Map();
    create.reset();
    return () => controller.abort();
  }, [isOpen]);

  const failed = (read: TemplateRead<unknown>) => read.status === "error" || read.status === "unavailable";
  const template = templates.data?.find(({ id }) => id === chosen);
  const plan = template && library.data ? planTemplate(template, library.data) : undefined;
  const options = (templates.data ?? []).map(({ id, title }) => ({ value: id, label: title }));

  const placeholderFields = useMemo(
    () => (template ? parsePlaceholderFields(template.placeholders) : []),
    [template],
  );

  const effectiveBaseTitle = baseTitle ?? template?.title ?? "";
  const effectiveBaseContent = baseContent ?? template?.content ?? "";

  const resolvedTitle = useMemo(() => {
    if (!template) return "";
    return renderTemplateText(effectiveBaseTitle, template.placeholders, placeholderValues).text;
  }, [effectiveBaseTitle, placeholderValues, template]);

  const resolvedContent = useMemo(() => {
    if (!template) return "";
    return renderTemplateText(effectiveBaseContent, template.placeholders, placeholderValues).text;
  }, [effectiveBaseContent, placeholderValues, template]);

  const remainingPlaceholders = useMemo(() => {
    if (!template) return [];
    return template.placeholders.filter(
      (token) => resolvedTitle.includes(token) || resolvedContent.includes(token),
    );
  }, [resolvedContent, resolvedTitle, template]);

  const normalizedDraft = template ? normalizePolicyDraft(resolvedTitle, resolvedContent) : undefined;

  const missing = !templates.data
    ? (failed(templates) ? "The templates could not be loaded." : "Loading the templates.")
    : !template ? "Choose a template."
      : !plan ? (failed(library) ? "The controls could not be loaded." : "Loading the controls.")
        : !normalizedDraft ? "Enter a policy title and policy text." : "";

  const failedReads: { label: string; read: TemplateRead<unknown> }[] = [
    ...(failed(templates) ? [{ label: "templates", read: templates }] : []),
    ...(failed(library) ? [{ label: "controls", read: library }] : []),
  ];
  const loadFailure = failedReads.length === 2
    ? "Could not load the templates and controls."
    : failedReads[0]
      ? `Could not load the ${failedReads[0].label}.`
      : undefined;
  const canRetry = failedReads.length > 0 && failedReads.every(({ read }) => read.status === "error");

  const hasEdits = Object.values(placeholderValues).some((value) => value.trim() !== "")
    || (baseTitle !== null && baseTitle !== template?.title)
    || (baseContent !== null && baseContent !== template?.content);

  function selectTemplate(nextId: string | undefined) {
    setChosen(nextId);
    setPlaceholderValues({});
    setBaseTitle(null);
    setBaseContent(null);
    setError("");
  }

  function updatePlaceholder(tokens: readonly string[], value: string) {
    setPlaceholderValues((current) => {
      const next = { ...current };
      for (const token of tokens) {
        next[token] = value;
      }
      return next;
    });
    setError("");
  }

  function handleTitleChange(nextValue: string) {
    if (!template) return;
    setBaseTitle(applyManualTemplateEdit(effectiveBaseTitle, template.placeholders, placeholderValues, nextValue));
    setError("");
  }

  function handleContentChange(nextValue: string) {
    if (!template) return;
    setBaseContent(applyManualTemplateEdit(effectiveBaseContent, template.placeholders, placeholderValues, nextValue));
    setError("");
  }

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !template || !plan || !normalizedDraft || create.isPending) return;
    const controlIds = plan.links.map((link) => link.controlId);
    const controls = controlIds.join(",");
    const draftKey = JSON.stringify(normalizedDraft);
    let attempt = attempts.current.get(template.id);
    if (!attempt) {
      attempt = { create: createRequestId(), draftKey, link: createRequestId(), controls };
    } else {
      if (!attempt.saved && attempt.draftKey !== draftKey) {
        attempt = { ...attempt, create: createRequestId(), draftKey };
      }
      if (attempt.controls !== controls) {
        attempt = { ...attempt, link: createRequestId(), controls };
      }
    }
    attempts.current.set(template.id, attempt);
    setError("");
    try {
      const { revision } = await create.mutateAsync({
        draft: normalizedDraft, template: { id: template.id, version: template.version }, controlIds, attempt, signal: withRequestTimeout(signal),
      });
      attempts.current.delete(template.id);
      onCreated({ revision, template, notLinked: plan.skipped });
    } catch (failure) {
      if (signal.aborted || onScopeFailure(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") {
        attempts.current.delete(template.id);
        setError("This request conflicts with a saved operation. Choose the template again.");
      } else if (attempt.saved) {
        if (!attempt.reported) {
          attempt.reported = true;
          invalidatePolicyData(queryClient, access, { keepMountedList: true });
          onSaved();
        }
        setError("The draft was saved, but it could not be linked to its controls. Try again to finish linking it.");
      } else {
        setError("Could not create the draft. Try again.");
      }
    }
  }

  return (
    <FormDrawer isOpen={isOpen} title="Start from a template" size="wide" isDirty={chosen !== initialId || hasEdits}
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Create draft" isSubmitting={create.isPending}
      disabledReason={missing || undefined} error={error || undefined}>
      <FormSection title="Template">
      {loadFailure && (
        <PageFailure
          kind="load"
          title={loadFailure}
          description={!canRetry ? "Reload the page to try again." : undefined}
          onRetry={canRetry ? () => failedReads.forEach(({ read }) => read.refetch()) : undefined}
        />
      )}
      <Selector label="Template" options={options} value={chosen}
        onChange={(value) => selectTemplate(value ?? undefined)}
        hasSearch searchPlaceholder="Search templates by title" isDisabled={create.isPending || !templates.data}
        isLoading={!templates.data && !failed(templates)}
        placeholder={templates.data ? "Choose a template" : failed(templates) ? "Templates could not be loaded" : "Loading templates"} emptyText="No templates match." />
      {template && plan && (
        <TemplateFacts template={template} plan={plan} remainingCount={remainingPlaceholders.length} />
      )}
      </FormSection>
      {template && plan && (
        <TemplateSummary
          template={template}
          plan={plan}
          placeholderFields={placeholderFields}
          placeholderValues={placeholderValues}
          title={resolvedTitle}
          content={resolvedContent}
          busy={create.isPending}
          onPlaceholderChange={updatePlaceholder}
          onTitleChange={handleTitleChange}
          onContentChange={handleContentChange}
        />
      )}
    </FormDrawer>
  );
}

function TemplateFacts({ template, plan, remainingCount }: {
  template: PolicyTemplate;
  plan: ReturnType<typeof planTemplate>;
  remainingCount: number;
}) {
  return (
    <>
      <Text as="p" dir="auto">{template.purpose}</Text>
      <Facts
        placement="stack"
        items={[
          { label: "Placeholders to fill in", value: <Text as="span" hasTabularNumbers>{remainingCount}</Text> },
          {
            label: "Active frameworks",
            value: plan.frameworks.length === 0 ? (
              <Text as="span" color="secondary">None lists this policy</Text>
            ) : (
              <TightStack>
                {plan.frameworks.map((served) => (
                  <Mark key={`${served.framework}/${served.edition}`} kind="framework" id={served.framework}>
                    <Text>
                      {served.name}
                      {served.codes.length > 0 && (
                        <>{" "}<Text as="span" type="supporting" color="secondary">{served.codes.join(", ")}</Text></>
                      )}
                    </Text>
                  </Mark>
                ))}
              </TightStack>
            ),
          },
        ]}
      />
    </>
  );
}

function TemplateSummary({
  template,
  plan,
  placeholderFields,
  placeholderValues,
  title,
  content,
  busy,
  onPlaceholderChange,
  onTitleChange,
  onContentChange,
}: {
  template: PolicyTemplate;
  plan: ReturnType<typeof planTemplate>;
  placeholderFields: readonly PlaceholderField[];
  placeholderValues: Record<string, string>;
  title: string;
  content: string;
  busy: boolean;
  onPlaceholderChange: (tokens: readonly string[], value: string) => void;
  onTitleChange: (value: string) => void;
  onContentChange: (value: string) => void;
}) {
  return (
    <>
      {template.guidance.length > 0 && (
        <FormSection title="Guidance" description="For you while you adapt the template. Not added to the policy.">
          <Rows aria-label="Guidance for this template">
            {template.guidance.map((note) => <ListItem key={note} label={<Text dir="auto">{note}</Text>} />)}
          </Rows>
        </FormSection>
      )}
      {placeholderFields.length > 0 && (
        <FormSection title="Placeholders">
            {placeholderFields.map((field) => (
              <TextInput
                key={field.id}
                label={field.label}
                description={field.description}
                isOptional
                isDisabled={busy}
                value={placeholderValues[field.tokens[0]!] ?? ""}
                onChange={(value) => onPlaceholderChange(field.tokens, value)}
              />
            ))}
        </FormSection>
      )}
      <FormSection title="Draft text">
      <Collapsible defaultIsOpen={false} trigger={<Text as="span" weight="semibold">Review and edit draft text</Text>}>
        <ContentStack>
          <TextInput
            label="Policy title"
            value={title}
            isDisabled={busy}
            onChange={onTitleChange}
          />
          <MarkdownEditor
            label="Policy text"
            value={content}
            rows={10}
            isDisabled={busy}
            placeholders={template.placeholders}
            hasPlaceholderCount={false}
            onChange={onContentChange}
          />
        </ContentStack>
      </Collapsible>
      </FormSection>
      <FormSection title="Linked to">
        {plan.links.length === 0 ? (
          <Text as="p" color="secondary">The draft is linked to no control.</Text>
        ) : (
          <Rows aria-label="Controls the draft is linked to">
            {plan.links.map((link) => <ListItem key={link.controlId} label={<Text dir="auto">{link.title}</Text>} />)}
          </Rows>
        )}
      </FormSection>
      {plan.skipped.length > 0 && (
        <FormSection title="Not linked">
          <Text as="p" color="secondary">
            {plan.skipped.length === 1 ? "This control is not added yet. Add it, then link the policy to it."
              : "These controls are not added yet. Add them, then link the policy to them."}
          </Text>
          <Rows aria-label="Controls the draft is not linked to">
            {plan.skipped.map((skipped) => <ListItem key={skipped.entryId} label={<Text dir="auto">{skipped.title}</Text>} />)}
          </Rows>
        </FormSection>
      )}
    </>
  );
}
