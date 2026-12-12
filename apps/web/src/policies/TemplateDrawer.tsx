import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Divider } from "@astryxdesign/core/Divider";
import { ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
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
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { linkPolicyControls } from "./linksTransport";
import { invalidateLinkReads, invalidatePolicyData } from "./queries";
import { planTemplate, type SkippedControl } from "./templatePlan";
import type { PolicyTemplate } from "./templatesTransport";
import { normalizePolicyDraft, writePolicy, type PolicyDraft, type PolicyRevision } from "./transport";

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

function placeholderLabel(token: string) {
  return token.replace(/^\[/, "").replace(/\]$/, "");
}

function applyPlaceholders(text: string, values: Record<string, string>): string {
  let result = text;
  for (const [token, raw] of Object.entries(values)) {
    const replacement = raw.trim();
    if (replacement) {
      result = result.replaceAll(token, replacement);
    }
  }
  return result;
}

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
  const [customTitle, setCustomTitle] = useState<string | null>(null);
  const [customContent, setCustomContent] = useState<string | null>(null);
  const [error, setError] = useState("");
  const attempts = useRef(new Map<string, Attempt>());
  const lifetime = useRef<AbortController | null>(null);

  const create = useMutation({
    mutationFn: async ({ draft, controlIds, attempt, signal }: {
      draft: PolicyDraft; controlIds: string[]; attempt: Attempt; signal: AbortSignal;
    }) => {
      const revision = await writePolicy(access, { kind: "create", draft }, attempt.create, signal);
      attempt.saved = revision;
      const links = controlIds.length > 0 ? await linkPolicyControls(access, revision.policyId, controlIds, attempt.link, signal) : [];
      return { revision, links };
    },
    onSuccess: ({ revision, links }) => {
      invalidatePolicyData(queryClient, access);
      return invalidateLinkReads(queryClient, access, revision.policyId, links);
    },
  });

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setChosen(initialId);
    setPlaceholderValues({});
    setCustomTitle(null);
    setCustomContent(null);
    setError("");
    attempts.current = new Map();
    create.reset();
    return () => controller.abort();
  }, [isOpen]);

  const failed = (read: TemplateRead<unknown>) => read.status === "error" || read.status === "unavailable";
  const template = templates.data?.find(({ id }) => id === chosen);
  const plan = template && library.data ? planTemplate(template, library.data) : undefined;
  const options = (templates.data ?? []).map(({ id, title }) => ({ value: id, label: title }));

  const resolvedTitle = useMemo(() => {
    if (!template) return "";
    if (customTitle !== null) return customTitle;
    return applyPlaceholders(template.title, placeholderValues);
  }, [customTitle, placeholderValues, template]);

  const resolvedContent = useMemo(() => {
    if (!template) return "";
    if (customContent !== null) return customContent;
    return applyPlaceholders(template.content, placeholderValues);
  }, [customContent, placeholderValues, template]);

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
    || (customTitle !== null && customTitle !== template?.title)
    || (customContent !== null && customContent !== template?.content);

  function selectTemplate(nextId: string | undefined) {
    setChosen(nextId);
    setPlaceholderValues({});
    setCustomTitle(null);
    setCustomContent(null);
    setError("");
  }

  function updatePlaceholder(token: string, value: string) {
    setPlaceholderValues((current) => {
      const next = { ...current, [token]: value };
      if (template && customContent !== null) {
        const previous = current[token]?.trim();
        const replacement = value.trim();
        if (previous && replacement) {
          setCustomContent((text) => (text ? text.replaceAll(previous, replacement) : text));
        } else if (replacement) {
          setCustomContent((text) => (text ? text.replaceAll(token, replacement) : text));
        }
      }
      return next;
    });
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
      const { revision } = await create.mutateAsync({ draft: normalizedDraft, controlIds, attempt, signal: withRequestTimeout(signal) });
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
      subtitle="Creates revision 1 as a draft. Nothing is in force until it is approved."
      onClose={onClose} onSubmit={() => void submit()} submitLabel="Create draft" isSubmitting={create.isPending}
      disabledReason={missing || undefined} error={error || undefined}>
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
        <TemplateSummary
          template={template}
          plan={plan}
          placeholderValues={placeholderValues}
          remainingCount={remainingPlaceholders.length}
          title={resolvedTitle}
          content={resolvedContent}
          busy={create.isPending}
          onPlaceholderChange={updatePlaceholder}
          onTitleChange={(value) => { setCustomTitle(value); setError(""); }}
          onContentChange={(value) => { setCustomContent(value); setError(""); }}
        />
      )}
    </FormDrawer>
  );
}

function TemplateSummary({
  template,
  plan,
  placeholderValues,
  remainingCount,
  title,
  content,
  busy,
  onPlaceholderChange,
  onTitleChange,
  onContentChange,
}: {
  template: PolicyTemplate;
  plan: ReturnType<typeof planTemplate>;
  placeholderValues: Record<string, string>;
  remainingCount: number;
  title: string;
  content: string;
  busy: boolean;
  onPlaceholderChange: (token: string, value: string) => void;
  onTitleChange: (value: string) => void;
  onContentChange: (value: string) => void;
}) {
  return (
    <ContentStack>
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
      {template.placeholders.length > 0 && (
        <PeekBlock title="Placeholders">
          <Text as="p" color="secondary">
            Fill in any placeholder now, or leave it to finish in the draft before submitting for review.
          </Text>
          <ContentStack>
            {template.placeholders.map((token) => (
              <TextInput
                key={token}
                label={placeholderLabel(token)}
                placeholder={token}
                isOptional
                isDisabled={busy}
                value={placeholderValues[token] ?? ""}
                onChange={(value) => onPlaceholderChange(token, value)}
              />
            ))}
          </ContentStack>
        </PeekBlock>
      )}
      <Collapsible defaultIsOpen={false} trigger={<Text as="span" weight="semibold">Review and edit draft text</Text>}>
        <ContentStack>
          <TextInput
            label="Policy title"
            value={title}
            isDisabled={busy}
            onChange={onTitleChange}
          />
          <TextArea
            label="Policy text"
            value={content}
            rows={10}
            isDisabled={busy}
            onChange={onContentChange}
          />
        </ContentStack>
      </Collapsible>
      <Divider />
      <PeekBlock title="Linked to">
        {plan.links.length === 0 ? (
          <Text as="p" color="secondary">The draft is linked to no control.</Text>
        ) : (
          <Rows aria-label="Controls the draft is linked to">
            {plan.links.map((link) => <ListItem key={link.controlId} label={<Text dir="auto">{link.title}</Text>} />)}
          </Rows>
        )}
      </PeekBlock>
      {plan.skipped.length > 0 && (
        <>
          <Divider />
          <PeekBlock title="Not linked">
            <Text as="p" color="secondary">
              {plan.skipped.length === 1 ? "This control is not added yet. Add it, then link the policy to it."
                : "These controls are not added yet. Add them, then link the policy to them."}
            </Text>
            <Rows aria-label="Controls the draft is not linked to">
              {plan.skipped.map((skipped) => <ListItem key={skipped.entryId} label={<Text dir="auto">{skipped.title}</Text>} />)}
            </Rows>
          </PeekBlock>
        </>
      )}
    </ContentStack>
  );
}
