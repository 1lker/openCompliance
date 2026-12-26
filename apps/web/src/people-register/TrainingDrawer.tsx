import { useTranslation } from "react-i18next";
import { translate } from "../i18n/people";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { firstProblem } from "../controls/formProblems";
import { ControlScopeError } from "../controls/transport";
import { allowedTypesText } from "../evidence-documents/uploadText";
import { acceptedFiles, declaredContentType, formatBytes, type DocumentLimits } from "../evidence-documents/transport";
import AudiencePicker from "../policy-acknowledgements/AudiencePicker";
import { useAudienceGroupsPicker } from "../policy-acknowledgements/useAudienceGroupsPicker";
import { useAudiencePeoplePicker } from "../policy-acknowledgements/useAudiencePeoplePicker";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { TEXT_MAX, TITLE_MAX, TRAINING_URL_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, saveOverRead, type SavedChange, type SavedField,
} from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast, useServerError } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { MissingNote } from "../ui/forms/useMissingInput";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { materialLabels } from "./MyTrainingPeek";
import type { Lesson } from "./TrainingCatalogue";
import { readQuestions, TrainingQuestionFields, type DraftQuestion, type QuestionProblem } from "./TrainingQuestionFields";
import { trainingQuery, trainingsQuery } from "./queries";
import {
  createTraining,
  updateTraining,
  uploadTrainingMaterial,
  type Training,
  type TrainingDetail,
  type TrainingInput,
  type TrainingMaterialFile,
  type TrainingMaterialKind,
  type TrainingQuestion,
} from "./transport";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { fileScanRefusal } from "../shared/fileScan";

type Field = "title" | "lesson" | "url" | "file" | "questions" | "dueDays" | "audience";

/** A training with the questions people answer now, right answers included. */
export type EditedTraining = Training & { questions: TrainingQuestion[] };

export function editedTraining({ training, questionVersions }: TrainingDetail): EditedTraining {
  return {
    ...training,
    questions: questionVersions.find((item) => item.version === training.questionVersion)?.questions ?? [],
  };
}

const MATERIAL_KINDS: readonly TrainingMaterialKind[] = ["video", "link", "file", "text"];

/** Why a chosen file cannot be material, before it is sent; the server checks the bytes either way. */
export function materialFileProblem(file: File, limits: DocumentLimits): string | undefined {
  if (file.size === 0) return translate("trainingDrawer.thisFileIsEmpty");
  if (!limits.contentTypes.includes(declaredContentType(file))) return translate("trainingDrawer.allowedFile", { types: allowedTypesText(limits) });
  if (file.size > limits.maxBytes) return translate("trainingDrawer.sizeLimit", { limit: formatBytes(limits.maxBytes) });
  return undefined;
}

/** A failed material upload, kept apart from a failed save so its reason shows on the file field. */
class MaterialUploadError extends Error {
  constructor(readonly failure: unknown) {
    super(translate("trainingDrawer.trainingMaterialUploadFailed"));
  }
}

const uploadProblems: Record<string, string> = {
  get document_type_not_allowed() { return translate("trainingDrawer.wrongFileType"); },
  get document_too_large() { return translate("trainingDrawer.oversizedFile"); },
  get document_empty() { return translate("trainingDrawer.thisFileIsEmpty"); },
};

const RENEWAL_OPTIONS = [
  { value: "once", get label() { return translate("trainingDrawer.once"); } },
  { value: "6", get label() { return translate("trainingDrawer.every6Months"); } },
  { value: "12", get label() { return translate("trainingDrawer.everyYear"); } },
  { value: "24", get label() { return translate("trainingDrawer.every2Years"); } },
];

/** What the form edits, as one record: the saved training's values, or what the person entered. */
type TrainingValues = {
  title: string;
  description: string;
  materialKind: TrainingMaterialKind;
  materialUrl: string;
  /** The stored file, or the chosen one, which has no ID yet. */
  materialFile: { id: string | null; fileName: string } | null;
  questions: DraftQuestion[];
  dueDays: string;
  renewal: string;
  audience: { everyone: boolean; groupIds: string[]; personIds: string[] };
};

function valuesOf(training: EditedTraining): TrainingValues {
  const { everyone, groups, people } = training.audience;
  return {
    title: training.title,
    description: training.description ?? "",
    materialKind: training.materialKind,
    materialUrl: training.materialUrl ?? "",
    materialFile: training.materialFile
      ? { id: training.materialFile.id, fileName: training.materialFile.fileName }
      : null,
    questions: training.questions,
    dueDays: String(training.dueDays),
    renewal: training.renewalMonths ? String(training.renewalMonths) : "once",
    audience: { everyone, groupIds: groups.map((group) => group.id), personIds: people.map((person) => person.id) },
  };
}

const VALUE_KEYS = [
  "title", "description", "materialKind", "materialUrl", "materialFile", "questions", "dueDays", "renewal",
  "audience",
] as const satisfies readonly (keyof TrainingValues)[];

/** Whether `value` is an http(s) address with a host and no credentials, as the server accepts. */
export function isMaterialUrl(value: string): boolean {
  if (!/^https?:\/\/[^\s/]/i.test(value) || value.length > TRAINING_URL_MAX) return false;
  try {
    const url = new URL(value);
    return (url.protocol === "https:" || url.protocol === "http:") && Boolean(url.hostname)
      && !url.username && !url.password;
  } catch {
    return false;
  }
}

/**
 * DESIGN.md pattern 2 (create and edit form) with pattern 9 (pickers): a training as text, a link, a video or a file, how long
 * people have to complete it, how often it repeats, and who takes it: everyone, directory groups, or named people.
 */
export default function TrainingDrawer({
  access,
  training: shownTraining,
  lesson,
  onClose,
  onSaved,
  onScopeError,
}: {
  access: WorkspaceAccess;
  /** The training to edit; null starts a new one. */
  training: EditedTraining | null;
  lesson?: Lesson;
  onClose: () => void;
  onSaved: (detail: TrainingDetail) => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  // The training as the form opened it. The one passed in moves on when the page reads it again.
  const [training, setTraining] = useState(shownTraining);
  const [savedChanges, setSavedChanges] = useState<SavedChange[]>([]);
  const [title, setTitle] = useState(training?.title ?? lesson?.title ?? "");
  const [description, setDescription] = useState(training?.description ?? lesson?.body ?? "");
  const [materialKind, setMaterialKind] = useState<TrainingMaterialKind>(training?.materialKind ?? (lesson ? "text" : "video"));
  const [materialUrl, setMaterialUrl] = useState(training?.materialUrl ?? "");
  const [materialFile, setMaterialFile] = useState<File | null>(null);
  const fileLimits = useQuery(trainingsQuery(access)).data?.fileLimits ?? null;
  const storedFile = useRef<{ file: File; requestId: string; stored?: TrainingMaterialFile } | null>(null);
  const [questions, setQuestions] = useState<DraftQuestion[]>(training?.questions ?? []);
  const [questionProblem, setQuestionProblem] = useState<QuestionProblem | null>(null);
  const [dueDays, setDueDays] = useState(String(training?.dueDays ?? 30));
  const [renewal, setRenewal] = useState(training?.renewalMonths ? String(training.renewalMonths) : training ? "once" : "12");
  const [everyone, setEveryone] = useState(training ? training.audience.everyone : !lesson);
  const [groupIds, setGroupIds] = useState<string[]>(training?.audience.groups.map((group) => group.id) ?? []);
  const [personIds, setPersonIds] = useState<string[]>(training?.audience.people.map((person) => person.id) ?? []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<Partial<Record<Field, string>>>({});
  const serverError = useServerError(error, firstProblem(problems));
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);
  useEffect(() => () => mutation.current?.abort(), []);

  const seedGroups = useMemo(
    () => training?.audience.groups.map((group) => ({ ...group, memberCount: 0 })),
    [training],
  );
  const seedPeople = useMemo(
    () => training?.audience.people.map((person) => ({ ...person, active: true, email: null, memberId: null })),
    [training],
  );
  const refuse = (failure: unknown) => {
    onScopeError(failure);
    stopUnlessDeferred(onClose);
  };
  const groupsPicker = useAudienceGroupsPicker({ access, enabled: !everyone, seedGroups, onScopeError: refuse });
  const peoplePicker = useAudiencePeoplePicker({ access, enabled: !everyone, activeOnly: true, seedPeople, onScopeError: refuse });

  /** Someone else saved this training meanwhile: keep what was typed, take the rest, and show both. */
  function showSavedChanges(opened: EditedTraining, saved: EditedTraining) {
    const named = [saved, opened];
    const groupName = (id: string) => groupsPicker.knownById.get(id)?.name
      ?? named.flatMap((item) => item.audience.groups).find((group) => group.id === id)?.name;
    const personName = (id: string) => peoplePicker.knownById.get(id)?.displayName
      ?? named.flatMap((item) => item.audience.people).find((person) => person.id === id)?.displayName;
    const fields: SavedField<TrainingValues>[] = [
      { key: "title", label: t("trainingDrawer.title"), show: (values) => values.title },
      {
        key: "description",
        label: saved.materialKind === "text" ? t("catalogue.lesson") : t("trainingDrawer.instructions"),
        show: (values) => values.description || null,
      },
      { key: "materialKind", label: t("trainingDrawer.material"), show: (values) => materialLabels[values.materialKind] },
      { key: "materialUrl", label: t("trainingDrawer.address"), show: (values) => values.materialUrl || null },
      { key: "materialFile", label: t("trainingDrawer.file"), show: (values) => values.materialFile?.fileName ?? null },
      {
        key: "questions",
        label: t("trainingDrawer.questions"),
        show: (values) => values.questions
          .map((item) => `${item.question} ${item.answer === null ? "" : item.options[item.answer] ?? ""}`.trim()).join("; ") || null,
      },
      { key: "dueDays", label: t("trainingDrawer.daysToComplete"), show: (values) => values.dueDays },
      {
        key: "renewal",
        label: t("trainingDrawer.repeats"),
        show: (values) => RENEWAL_OPTIONS.find((option) => option.value === values.renewal)?.label ?? values.renewal,
      },
      {
        key: "audience",
        label: t("panelSections.audience"),
        show: ({ audience }) => {
          if (audience.everyone) return t("trainingList.everyone");
          const names = [...audience.groupIds.map(groupName), ...audience.personIds.map(personName)];
          return names.every((name) => name !== undefined) ? names.join(", ") : null;
        },
      },
    ];
    const typed: TrainingValues = {
      title, description, materialKind, materialUrl, questions, dueDays, renewal,
      materialFile: materialFile ? { id: null, fileName: materialFile.name } : valuesOf(opened).materialFile,
      audience: { everyone, groupIds, personIds },
    };
    const { draft, changes } = mergeSavedChanges(valuesOf(opened), valuesOf(saved), typed, fields);
    setTraining(saved);
    setTitle(draft.title);
    setDescription(draft.description);
    setMaterialKind(draft.materialKind);
    setMaterialUrl(draft.materialUrl);
    setQuestions(draft.questions);
    setDueDays(draft.dueDays);
    setRenewal(draft.renewal);
    setEveryone(draft.audience.everyone);
    setGroupIds(draft.audience.groupIds);
    setPersonIds(draft.audience.personIds);
    setSavedChanges(changes);
  }

  function submit() {
    if (mutation.current) return;
    const trimmedTitle = title.trim();
    const isFile = materialKind === "file";
    const needsUrl = materialKind === "link" || materialKind === "video";
    const url = materialUrl.trim();
    const keptFile = isFile && !materialFile ? training?.materialFile ?? null : null;
    const days = /^\d{1,3}$/.test(dueDays.trim()) ? Number(dueDays.trim()) : NaN;
    const next: Partial<Record<Field, string>> = {};
    if (!trimmedTitle || trimmedTitle.length > TITLE_MAX || trimmedTitle.includes("\n")) next.title = translate("trainingDrawer.nameTheTrainingInOneLine");
    if (materialKind === "text" && !description.trim()) next.lesson = t("catalogue.required");
    if (needsUrl && !isMaterialUrl(url)) next.url = translate("trainingDrawer.enterAnAddressThatStartsWithHttps");
    if (isFile && !materialFile && !keptFile) next.file = translate("trainingDrawer.chooseTheFilePeopleShouldTake");
    if (isFile && materialFile && fileLimits) {
      const problem = materialFileProblem(materialFile, fileLimits);
      if (problem) next.file = problem;
    }
    const asked = readQuestions(questions);
    setQuestionProblem("problem" in asked ? asked.problem : null);
    if ("problem" in asked) next.questions = asked.problem.message;
    if (!(days >= 1 && days <= 365)) next.dueDays = translate("trainingDrawer.enter1To365Days");
    if (!everyone && groupIds.length === 0 && personIds.length === 0) next.audience = translate("trainingDrawer.chooseEveryoneAGroupOrAPerson");
    setProblems(next);
    if (Object.keys(next).length || "problem" in asked) return;

    const input: TrainingInput = {
      title: trimmedTitle,
      description: description.trim() || undefined,
      materialKind,
      ...(needsUrl ? { materialUrl: url } : {}),
      questions: asked.questions,
      dueDays: days,
      renewalMonths: renewal === "once" ? undefined : Number(renewal),
      audience: everyone ? { everyone: true, groupIds: [], personIds: [] } : { everyone: false, groupIds, personIds },
    };
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    setSavedChanges([]);
    serverError.submitted();
    // A new file is stored first, under one request ID per chosen file, so a retry after a failed save reuses it.
    const fileStep: Promise<string | undefined> = !isFile
      ? Promise.resolve(undefined)
      : keptFile
        ? Promise.resolve(keptFile.id)
        : (() => {
          const file = materialFile as File;
          if (storedFile.current?.file !== file) storedFile.current = { file, requestId: createRequestId() };
          const pending = storedFile.current;
          if (pending.stored) return Promise.resolve(pending.stored.id);
          return uploadTrainingMaterial(access, file, pending.requestId, controller.signal).then((stored) => {
            pending.stored = stored;
            return stored.id;
          }, (failure: unknown) => {
            throw new MaterialUploadError(failure);
          });
        })();
    const request: Promise<TrainingDetail> = fileStep.then((fileId) => {
      const sent: TrainingInput = fileId ? { ...input, materialFileId: fileId } : input;
      if (training) {
        return saveOverRead({
          opened: training,
          save: (read) => updateTraining(access, read, sent, withRequestTimeout(controller.signal)),
          reload: async () => editedTraining(
            await queryClient.fetchQuery({ ...trainingQuery(access, training.id), staleTime: 0 }),
          ),
          changesForm: (saved) => hasSavedChanges(valuesOf(training), valuesOf(saved), VALUE_KEYS),
        });
      }
      const key = JSON.stringify(sent);
      if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
      return createTraining(access, sent, requestKey.current.id, withRequestTimeout(controller.signal));
    });
    void request.then(
      (detail) => {
        if (controller.signal.aborted) return;
        requestKey.current = undefined;
        toast.done(training ? translate("trainingDrawer.trainingSaved") : translate("trainingDrawer.trainingAdded"));
        onSaved(detail);
      },
      (caught: unknown) => {
        if (controller.signal.aborted) return;
        if (training && caught instanceof RecordChangedError) {
          showSavedChanges(training, caught.saved as EditedTraining);
          return;
        }
        const failure = caught instanceof MaterialUploadError ? caught.failure : caught;
        const code = apiErrorCode(failure);
        const uploadProblem = caught instanceof MaterialUploadError ? (code && uploadProblems[code]) || fileScanRefusal(failure) : undefined;
        if (uploadProblem) {
          setProblems({ file: uploadProblem });
          return;
        }
        if (failure instanceof ControlScopeError
          || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403))) refuse(failure);
        else if (code === "training_title_taken") setProblems({ title: translate("trainingDrawer.anotherTrainingHasThisName") });
        else if (code === "training_limit") setError(translate("trainingDrawer.trainingLimit"));
        else if (code === "training_questions_invalid") setError(translate("trainingDrawer.questionsRefused"));
        else if (code === "training_material_url_invalid") setProblems({ url: translate("trainingDrawer.enterAnAddressThatStartsWithHttps") });
        else if (code === "training_material_file_unknown") {
          storedFile.current = null;
          setProblems({ file: translate("trainingDrawer.missingFile") });
        } else if (code === "document_storage_unavailable") setError(translate("trainingDrawer.storageUnavailable"));
        else if (code === "training_audience_empty") setProblems({ audience: translate("trainingDrawer.chooseEveryoneAGroupOrAPerson") });
        else if (code === "training_audience_unknown") {
          setProblems({ audience: translate("trainingDrawer.audienceChanged") });
        } else if (code === "request_id_reused") {
          requestKey.current = undefined;
          setError(translate("trainingDrawer.conflictingTraining"));
        } else setError(training ? translate("trainingDrawer.couldNotSaveTheTrainingTryAgain") : translate("trainingDrawer.couldNotAddTheTrainingTryAgain"));
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const status = (field: Field) => problems[field] ? { type: "error" as const, message: problems[field] } : undefined;
  const audienceChanged = () => setProblems((current) => ({ ...current, audience: undefined }));
  const dirty = training
    ? title !== training.title || materialUrl !== (training.materialUrl ?? "") || materialFile !== null
      || description !== (training.description ?? "")
      || materialKind !== training.materialKind || dueDays !== String(training.dueDays)
      || everyone !== training.audience.everyone
      || groupIds.join() !== training.audience.groups.map((group) => group.id).join()
      || personIds.join() !== training.audience.people.map((person) => person.id).join()
      || renewal !== (training.renewalMonths ? String(training.renewalMonths) : "once")
      || JSON.stringify(questions) !== JSON.stringify(training.questions)
    : title !== (lesson?.title ?? "") || description !== (lesson?.body ?? "")
      || Boolean(materialUrl || materialFile || groupIds.length || personIds.length || questions.length)
      || everyone !== !lesson || dueDays !== "30" || renewal !== "12";

  return (
    <FormDrawer
      title={training ? t("trainingDrawer.editTraining") : t("trainingDrawer.newTraining")}
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={submit}
      submitLabel={training ? t("trainingDrawer.saveTraining") : t("trainingDrawer.addTraining")}
      isSubmitting={busy}
      isDirty={dirty}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      {savedChanges.length > 0 && <SavedChangesNotice changes={savedChanges} />}
      <FormSection title={t("panelSections.basics")}>
      <TextInput
        label={t("trainingDrawer.title")}
        placeholder={t("trainingDrawer.forExampleSecurityAwareness2027")}
        value={title}
        onChange={setTitle}
        status={status("title")}
        isDisabled={busy}
      />
      <TextArea
        label={materialKind === "text" ? t("catalogue.lesson") : t("trainingDrawer.instructions")}
        isOptional={materialKind !== "text"}
        rows={materialKind === "text" ? 12 : undefined}
        status={materialKind === "text" ? status("lesson") : undefined}
        labelTooltip={materialKind === "text" ? t("catalogue.hint") : t("trainingDrawer.shownToEachPersonBesideTheMaterial")}
        value={description}
        maxLength={TEXT_MAX}
        onChange={setDescription}
        isDisabled={busy}
      />
      </FormSection>
      <FormSection title={t("panelSections.material")}>
      <RadioList
        label={t("trainingDrawer.material")}
        isLabelHidden
        value={materialKind}
        isDisabled={busy}
        onChange={(value) => setMaterialKind(MATERIAL_KINDS.find((kind) => kind === value) ?? "video")}
      >
        <RadioListItem value="video" label={t("trainingDrawer.chooseVideo")} />
        <RadioListItem value="link" label={t("trainingDrawer.chooseLink")} />
        <RadioListItem
          value="file"
          label={t("trainingDrawer.chooseFile")}
          isDisabled={!fileLimits && materialKind !== "file"}
          description={fileLimits ? undefined : t("trainingDrawer.storageNotConfigured")}
        />
        <RadioListItem value="text" label={t("catalogue.text")} />
      </RadioList>
      {materialKind === "file" ? (
        <FileInput
          label={training?.materialFile ? t("trainingDrawer.replaceTheFile") : t("trainingDrawer.file")}
          isOptional={Boolean(training?.materialFile)}
          value={materialFile}
          onChange={(next) => setMaterialFile(Array.isArray(next) ? next[0] ?? null : next)}
          accept={fileLimits ? acceptedFiles(fileLimits) : undefined}
          description={training?.materialFile && !materialFile
            ? t("trainingDrawer.currentFile", { name: training.materialFile.fileName })
            : fileLimits ? t("trainingDrawer.fileHint", { types: allowedTypesText(fileLimits), limit: formatBytes(fileLimits.maxBytes) }) : undefined}
          status={status("file")}
          isDisabled={busy}
        />
      ) : materialKind === "text" ? null : (
        <TextInput
          label={t("trainingDrawer.address")}
          type="url"
          placeholder={t("trainingDrawer.addressPlaceholder")}
          value={materialUrl}
          onChange={setMaterialUrl}
          status={status("url")}
          isDisabled={busy}
        />
      )}
      </FormSection>
      <TrainingQuestionFields
        questions={questions}
        problem={questionProblem}
        isDisabled={busy}
        onChange={(next) => { setQuestions(next); setQuestionProblem(null); }}
      />
      <FormSection title={t("panelSections.schedule")}>
      <FieldPair>
      <TextInput
        label={t("trainingDrawer.daysToComplete")}
        labelTooltip={t("trainingDrawer.countedFromTheDayItIsAssigned")}
        inputMode="numeric"
        value={dueDays}
        onChange={setDueDays}
        status={status("dueDays")}
        isDisabled={busy}
      />
      <Selector
        label={t("trainingDrawer.repeats")}
        labelTooltip={t("trainingDrawer.renewalHint")}
        options={RENEWAL_OPTIONS}
        value={renewal}
        onChange={(value) => setRenewal(value ?? "once")}
        isDisabled={busy}
      />
      </FieldPair>
      </FormSection>
      <FormSection title={t("panelSections.audience")}>
      <CheckboxInput
        label={t("trainingDrawer.assignToEveryone")}
        description={t("trainingDrawer.everyoneHint")}
        value={everyone}
        onChange={(next) => { setEveryone(next); audienceChanged(); }}
        isDisabled={busy}
        status={everyone ? status("audience") : undefined}
      />
      {!everyone && (
        <AudiencePicker
          groups={groupsPicker.groups}
          people={peoplePicker.people}
          knownGroupsById={groupsPicker.knownById}
          knownPeopleById={peoplePicker.knownById}
          selectedGroupIds={groupIds}
          selectedPersonIds={personIds}
          onGroupsChange={(next) => { setGroupIds(next); audienceChanged(); }}
          onPeopleChange={(next) => { setPersonIds(next); audienceChanged(); }}
          groupsHasMore={groupsPicker.hasMore}
          groupsLoadingMore={groupsPicker.loadingMore}
          onLoadMoreGroups={groupsPicker.loadMore}
          groupsError={groupsPicker.error || undefined}
          onRetryGroups={groupsPicker.retry}
          peopleHasMore={peoplePicker.hasMore}
          peopleHasMultiplePages={peoplePicker.hasMultiplePages}
          peopleLoading={peoplePicker.loading}
          peopleLoadingMore={peoplePicker.loadingMore}
          onLoadMorePeople={peoplePicker.loadMore}
          peopleSearchQuery={peoplePicker.searchQuery}
          onPeopleSearchChange={peoplePicker.setSearchQuery}
          peopleError={peoplePicker.error || undefined}
          onRetryPeople={peoplePicker.retry}
          groupsDescription={t("trainingDrawer.everyoneInTheGroupNowAndLater")}
          isLoading={!groupsPicker.hasLoaded && groupsPicker.loading}
          isDisabled={busy}
        />
      )}
      {!everyone && <MissingNote status={status("audience")} />}
      </FormSection>
    </FormDrawer>
  );
}
