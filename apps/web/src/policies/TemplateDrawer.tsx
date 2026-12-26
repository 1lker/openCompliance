import { TipTextInput } from "../ui/forms/TipTextInput";
import DraftAction, { useDraftingAction } from "../ai-drafting/DraftAction";
import { useTranslation } from "react-i18next";
import { languageNames, loadLanguage, resolveLanguage, type Language } from "../i18n";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import type { StarterLibrary } from "../starter-controls/transport";
import { programProfileQuery, type ProgramAnswers } from "../program-profile/transport";
import { workspaceHref } from "../routes/paths";
import { isRoleRestricted } from "../workspace-session/selectors";
import { useSessionNames } from "../workspace-session/sessionNames";
import { profileFill, retainProfileFields } from "./templateProfile";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { ActionLink, ContentStack, Facts, PageFailure, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { MarkdownEditor } from "../ui/forms/MarkdownEditor";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { linkPolicyControls } from "./linksTransport";
import { invalidateLinkReads, invalidatePolicyData } from "./queries";
import {
  applyManualTemplateEdit,
  carryPlaceholderValues,
  parsePlaceholderFields,
  renderTemplateText,
  valuesInMarkdown,
  type PlaceholderField,
} from "./templatePlaceholders";
import { planTemplate, type SkippedControl } from "./templatePlan";
import { BASE_TEMPLATE_LANGUAGE, templateIn, templateLanguages, type PolicyTemplate } from "./templatesTransport";
import { normalizePolicyDraft, writePolicy, type PolicyDraft, type PolicyRevision, type TemplateStart } from "./transport";
import { MissingNote, useMissingInput } from "../ui/forms/useMissingInput";

/** A list read through the query cache, as the drawer needs it. */
export type TemplateRead<T> = { data: T | undefined; status: string; refetch: () => void };

/** The draft a template created, and the controls it names that the draft is not linked to. */
export type TemplateDraft = {
  revision: PolicyRevision;
  /** The template with its texts in the language the draft was started in. */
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
  const drafting = useDraftingAction(access);
  const { t, i18n } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [reviewing, setReviewing] = useState(false);
  const [chosen, setChosen] = useState<string>();
  // The language of the policy text: the reader's own when the drawer opens, then the one they pick. A change of the
  // interface language must never rewrite an open draft.
  const [picked, setPicked] = useState<Language>();
  const { workspaceName } = useSessionNames(access);
  const narrow = useIsNarrow();
  const canReadProfile = !isRoleRestricted(access, "program-profile");
  // Capture one set of defaults per drawer. A background refresh must never rewrite an open draft.
  const [profile, setProfile] = useState<{ answers?: ProgramAnswers; name?: string; failed: boolean }>();
  const read = useQuery({ ...programProfileQuery(access), enabled: isOpen && canReadProfile && !profile });
  useEffect(() => {
    if (!isOpen) setProfile(undefined);
    else if (canReadProfile && !profile && !read.isFetching && !read.isPending) {
      setProfile({ answers: read.isError ? undefined : read.data?.answers, name: workspaceName, failed: read.isError });
    }
  }, [isOpen, canReadProfile, profile, read.isFetching, read.isPending, read.isError, read.data, workspaceName]);
  const [edits, setPlaceholderValues] = useState<Record<string, string>>({});
  const [baseTitle, setBaseTitle] = useState<string | null>(null);
  const [baseContent, setBaseContent] = useState<string | null>(null);
  const [error, setError] = useState("");
  // The templates whose draft is saved but not linked yet, with the language it was saved in.
  const [savedIn, setSavedIn] = useState<Record<string, Language>>({});
  const attempts = useRef(new Map<string, Attempt>());
  const lifetime = useRef<AbortController | null>(null);

  const readerLanguage = resolveLanguage(i18n.language, BASE_TEMPLATE_LANGUAGE);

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
    setReviewing(false);
    setChosen(initialId);
    setPicked(readerLanguage);
    setPlaceholderValues({});
    setBaseTitle(null);
    setBaseContent(null);
    setError("");
    setSavedIn({});
    attempts.current = new Map();
    create.reset();
    return () => controller.abort();
  }, [isOpen]);

  const failed = (read: TemplateRead<unknown>) => read.status === "error" || read.status === "unavailable";
  const offered = templateLanguages(templates.data);
  const wanted = (chosen ? savedIn[chosen] : undefined) ?? picked ?? readerLanguage;
  const listed = offered.includes(wanted) ? wanted : BASE_TEMPLATE_LANGUAGE;
  const shipped = templates.data?.find(({ id }) => id === chosen);
  const { template, language } = useMemo(
    () => (shipped ? templateIn(shipped, listed) : { template: undefined, language: listed }),
    [shipped, listed],
  );
  // The profile's facts are written into the text in the text's language, so they wait for that language's words. The
  // English ones are always here, and stand in when the others cannot be read.
  const [wordsRead, setWordsRead] = useState<Language>(BASE_TEMPLATE_LANGUAGE);
  useEffect(() => {
    if (!isOpen) {
      // The next opening waits for the words again: these may have been the English stand-ins.
      setWordsRead(BASE_TEMPLATE_LANGUAGE);
      return;
    }
    if (language === BASE_TEMPLATE_LANGUAGE) {
      setWordsRead(language);
      return;
    }
    let current = true;
    const read = () => { if (current) setWordsRead(language); };
    loadLanguage(language).then(read, () => {
      if (current) toast.failed(t("shell-home:languageFailed", { language: languageNames[language] }));
      read();
    });
    return () => { current = false; };
  }, [isOpen, language]);
  const loadingProfile = (canReadProfile && !profile) || wordsRead !== language;
  const plan = template && library.data ? planTemplate(template, library.data) : undefined;
  const options = (templates.data ?? []).map((item) => ({ value: item.id, label: templateIn(item, listed).template.title }));

  const placeholderFields = useMemo(
    () => (template ? parsePlaceholderFields(template.placeholders) : []),
    [template],
  );

  const fill = useMemo(() => template && shipped && wordsRead === language ? profileFill({
    template, shipped, language, answers: profile?.answers, workspaceName: profile ? profile.name : workspaceName,
  }) : undefined, [template, shipped, language, wordsRead, profile, workspaceName]);
  const placeholderValues = useMemo(() => ({ ...fill?.values, ...edits }), [fill, edits]);
  const contentValues = useMemo(() => valuesInMarkdown(placeholderValues), [placeholderValues]);
  const initialContent = fill?.content ?? template?.content ?? "";
  const effectiveBaseTitle = baseTitle ?? template?.title ?? "";
  const effectiveBaseContent = baseContent ?? initialContent;

  const resolvedTitle = useMemo(() => {
    if (!template) return "";
    return renderTemplateText(effectiveBaseTitle, template.placeholders, placeholderValues).text;
  }, [effectiveBaseTitle, placeholderValues, template]);

  const resolvedContent = useMemo(() => {
    if (!template) return "";
    return renderTemplateText(effectiveBaseContent, template.placeholders, contentValues).text;
  }, [effectiveBaseContent, contentValues, template]);

  const remainingPlaceholders = useMemo(() => {
    if (!template) return [];
    return template.placeholders.filter(
      (token) => resolvedTitle.includes(token) || resolvedContent.includes(token),
    );
  }, [resolvedContent, resolvedTitle, template]);

  // One field can stand for several spellings of a placeholder: count the fields still empty, as the form lists them.
  const remainingFieldCount = placeholderFields.filter(
    (field) => field.tokens.some((token) => remainingPlaceholders.includes(token)),
  ).length;

  const normalizedDraft = template ? normalizePolicyDraft(resolvedTitle, resolvedContent) : undefined;

  const blocked = !templates.data
    ? (failed(templates) ? t("policies.templatesUnavailable") : t("policies.loadingTheTemplates"))
    : !template ? undefined
      : !plan ? (failed(library) ? t("policies.controlsUnavailable") : t("policies.loadingTheControls"))
        : loadingProfile ? t("policies.profileFill.loading") : undefined;

  const failedReads: { label: string; read: TemplateRead<unknown> }[] = [
    ...(failed(templates) ? [{ label: "templates", read: templates }] : []),
    ...(failed(library) ? [{ label: "controls", read: library }] : []),
  ];
  const loadFailure = failedReads.length === 2
    ? t("policies.couldNotLoadTheTemplatesAndControls")
    : failedReads[0]
      ? t(failedReads[0].label === "templates" ? "policies.loadTemplatesFailed" : "policies.loadControlsFailed")
      : undefined;
  const canRetry = failedReads.length > 0 && failedReads.every(({ read }) => read.status === "error");

  const isSaved = chosen !== undefined && savedIn[chosen] !== undefined;
  const hasTextEdits = (baseTitle !== null && baseTitle !== template?.title) || (baseContent !== null && baseContent !== initialContent);
  const hasEdits = hasTextEdits || Object.entries(edits).some(([token, value]) => value.trim() !== (fill?.values[token] ?? ""));

  function selectTemplate(nextId: string | undefined) {
    setReviewing(false);
    setChosen(nextId);
    setPlaceholderValues({});
    setBaseTitle(null);
    setBaseContent(null);
    setError("");
  }

  /** Shows the templates in another language, with the placeholder values already typed. */
  function selectLanguage(next: Language) {
    if (shipped && template) {
      setPlaceholderValues((current) => carryPlaceholderValues(current, template.placeholders, templateIn(shipped, next).template.placeholders));
    }
    setBaseTitle(null);
    setBaseContent(null);
    setPicked(next);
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
    setBaseContent(applyManualTemplateEdit(effectiveBaseContent, template.placeholders, contentValues, nextValue));
    setError("");
  }

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || loadingProfile || !template || !plan || !normalizedDraft || create.isPending) return;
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
        draft: normalizedDraft, template: { id: template.id, version: template.version, language }, controlIds, attempt, signal: withRequestTimeout(signal),
      });
      attempts.current.delete(template.id);
      onCreated({ revision, template, notLinked: plan.skipped });
    } catch (failure) {
      if (signal.aborted || onScopeFailure(failure)) return;
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") {
        attempts.current.delete(template.id);
        setSavedIn(({ [template.id]: _, ...rest }) => rest);
        setError(t("policies.templateConflict"));
      } else if (attempt.saved) {
        if (!attempt.reported) {
          attempt.reported = true;
          invalidatePolicyData(queryClient, access, { keepMountedList: true });
          onSaved();
        }
        setSavedIn((current) => ({ ...current, [template.id]: language }));
        setError(t("policies.couldNotLinkSavedDraft"));
      } else {
        setError(t("policies.couldNotCreateTheDraftTryAgain"));
      }
    }
  }

  const { showMissing, missingStatus } = useMissingInput(!template ? ["template", t("policies.chooseTemplateRequired")]
    : normalizedDraft ? null : ["draft", t("policies.enterAPolicyTitleAndPolicyText")], isOpen);
  return (
    <FormDrawer isOpen={isOpen} title={t("policies.startFromATemplate")} size="wide" isDirty={chosen !== initialId || hasEdits}
      onClose={onClose} onSubmit={() => void submit()} submitLabel={t("policies.createDraft")} isSubmitting={create.isPending}
      onMissing={showMissing} disabledReason={blocked} error={error || undefined}>
      <ContentStack>
      {loadFailure && (
        <PageFailure
          kind="load"
          title={loadFailure}
          description={!canRetry ? t("policies.reloadThePageToTryAgain") : undefined}
          onRetry={canRetry ? () => failedReads.forEach(({ read }) => read.refetch()) : undefined}
        />
      )}
      <Selector label={t("policies.template")} status={missingStatus("template")} options={options} value={chosen}
        onChange={(value) => selectTemplate(value ?? undefined)}
        hasSearch searchPlaceholder={t("policies.searchTemplatesByTitle")} isDisabled={create.isPending || !templates.data}
        isLoading={!templates.data && !failed(templates)}
        placeholder={templates.data ? t("policies.chooseATemplate") : failed(templates) ? t("policies.templateLoadFailed") : t("policies.loadingTemplates")} emptyText={t("policies.noTemplatesMatch")} />
      <Selector label={t("policies.templateLanguage")} options={offered.map((code) => ({ value: code, label: languageNames[code] }))} value={language}
        onChange={(value) => selectLanguage(offered.find((code) => code === value) ?? language)}
        isDisabled={create.isPending || !templates.data || hasTextEdits || isSaved}
        disabledMessage={isSaved ? t("policies.templateLanguageSaved") : hasTextEdits ? t("policies.templateLanguageLocked") : undefined} />
      {template && plan && (
        <TemplateFacts template={template} plan={plan} remainingCount={remainingFieldCount} />
      )}
      {template && profile?.failed && <Text color="secondary">{t("policies.profileFill.unavailable")}</Text>}
      </ContentStack>
      {fill && profile?.answers && (
        <FormSection title={t("policies.profileFill.title")}
          description={t("policies.profileFill.destination")}
          actions={<ActionLink label={t("policies.profileFill.link")} aria-label={t("policies.profileFill.open")} href={workspaceHref("program-profile")} isExternal />}>
          <Facts placement={narrow ? "pane" : "peek"} items={[
            ...fill.fields.filter(({ value }) => value).map(({ key, value }) => ({
              label: t(`policies.profileFill.${key}`),
              value: <Text dir="auto">{value}</Text>,
            })),
            {
              label: t("policies.profileFill.missing"),
              value: fill.fields.filter(({ value }) => !value).map(({ key }) => t(`policies.profileFill.${key}`)).join(", "),
            },
          ]} />
        </FormSection>
      )}
      {template && plan && !loadingProfile && (
        <TemplateSummary
          template={template}
          plan={plan}
          placeholderFields={placeholderFields}
          placeholderValues={placeholderValues}
          title={resolvedTitle}
          content={resolvedContent}
          reviewing={reviewing}
          onReview={setReviewing}
          draftAction={drafting.visible && <DraftAction drafting={drafting} key={`${template.id}:${language}`} access={access} input={{ templateId: template.id, language }}
            onScopeFailure={onScopeFailure}
            prepare={(text) => {
              const base = fill ? retainProfileFields(text, fill, contentValues) : text;
              return { base, text: renderTemplateText(base, template.placeholders, contentValues).text };
            }}
            busy={create.isPending}
            onAccept={(text, base) => {
              setBaseContent(applyManualTemplateEdit(base, template.placeholders, contentValues, text));
              setError("");
              setReviewing(true);
            }} />}
          busy={create.isPending}
          onPlaceholderChange={updatePlaceholder}
          onTitleChange={handleTitleChange}
          onContentChange={handleContentChange}
        />
      )}
      <MissingNote status={missingStatus("draft")} />
    </FormDrawer>
  );
}

function TemplateFacts({ template, plan, remainingCount }: {
  template: PolicyTemplate;
  plan: ReturnType<typeof planTemplate>;
  remainingCount: number;
}) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <>
      <Text as="p" dir="auto">{template.purpose}</Text>
      <Facts
        placement="stack"
        items={[
          { label: t("policies.placeholdersToFillIn"), value: <Text as="span" hasTabularNumbers>{formatInlineCount(remainingCount)}</Text> },
          {
            label: t("policies.activeFrameworks"),
            value: plan.frameworks.length === 0 ? (
              <Text as="span" color="secondary">{t("policies.noneListsThisPolicy")}</Text>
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
  reviewing,
  onReview,
  draftAction,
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
  reviewing: boolean;
  onReview: (open: boolean) => void;
  draftAction: React.ReactNode;
  busy: boolean;
  onPlaceholderChange: (tokens: readonly string[], value: string) => void;
  onTitleChange: (value: string) => void;
  onContentChange: (value: string) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <>
      {template.guidance.length > 0 && (
        <FormSection title={t("policies.guidance")} description={t("policies.guidanceHint")}>
          <Rows aria-label={t("policies.guidanceForThisTemplate")}>
            {template.guidance.map((note) => <ListItem key={note} label={<Text dir="auto">{note}</Text>} />)}
          </Rows>
        </FormSection>
      )}
      {placeholderFields.length > 0 && (
        <FormSection title={t("policies.placeholders")}>
            {placeholderFields.map((field) => (
              <TipTextInput
                key={field.id}
                label={field.label}
                labelTooltip={field.description}
                isOptional
                isDisabled={busy}
                value={placeholderValues[field.tokens[0]!] ?? ""}
                onChange={(value) => onPlaceholderChange(field.tokens, value)}
              />
            ))}
        </FormSection>
      )}
      <FormSection title={t("policies.draftText")} description={draftAction ? t("aiDraft.intro") : undefined} actions={draftAction}>
      <Collapsible isOpen={reviewing} onOpenChange={onReview} trigger={<Text as="span" weight="semibold">{t("policies.reviewAndEditDraftText")}</Text>}>
        <ContentStack>
          <TextInput
            label={t("policies.policyTitle")}
            value={title}
            isDisabled={busy}
            onChange={onTitleChange}
          />
          <MarkdownEditor
            label={t("policies.policyText")}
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
      <FormSection title={t("policies.linkedTo")}>
        {plan.links.length === 0 ? (
          <Text as="p" color="secondary">{t("policies.theDraftIsLinkedToNoControl")}</Text>
        ) : (
          <Rows aria-label={t("policies.controlsTheDraftIsLinkedTo")}>
            {plan.links.map((link) => <ListItem key={link.controlId} label={<Text dir="auto">{link.title}</Text>} />)}
          </Rows>
        )}
      </FormSection>
      {plan.skipped.length > 0 && (
        <FormSection title={t("policies.notLinked")}>
          <Text as="p" color="secondary">
            {t("policies.addThenLink", { count: plan.skipped.length })}
          </Text>
          <Rows aria-label={t("policies.controlsTheDraftIsNotLinkedTo")}>
            {plan.skipped.map((skipped) => <ListItem key={skipped.entryId} label={<Text dir="auto">{skipped.title}</Text>} />)}
          </Rows>
        </FormSection>
      )}
    </>
  );
}
