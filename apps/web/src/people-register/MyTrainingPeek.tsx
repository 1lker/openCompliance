import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { formatBytes } from "../evidence-documents/transport";
import { apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts, PageFailure } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { PeopleStatus } from "./PeopleStatus";
import { WrittenText } from "../ui/WrittenText";
import { myTrainingsQuery, peopleKeys } from "./queries";
import { answerMyTraining, completeMyTraining, myTrainingMaterialHref, type MyTraining, type TrainingMaterialFile } from "./transport";
import { TextLink } from "../ui/layout/TextLink";

export function renewalText(months: number | null): string {
  if (months === null) return translate("myTrainingPeek.once");
  if (months === 12) return translate("myTrainingPeek.everyYear");
  return months === 1 ? translate("myTrainingPeek.monthly") : translate("myTrainingPeek.months", { value: inlineCount(months) });
}

export const materialLabels: Record<MyTraining["materialKind"], string> = { get text() { return translate("catalogue.text"); }, get link() { return translate("myTrainingPeek.link"); }, get video() { return translate("myTrainingPeek.video"); }, get file() { return translate("myTrainingPeek.file"); } };

/** The material as a link: an uploaded file downloads from `fileHref`, any other material opens its site in a new tab. */
export function MaterialLink({ materialUrl, materialFile, fileHref }: {
  materialUrl: string | null;
  materialFile: TrainingMaterialFile | null;
  fileHref: string;
}) {
  if (materialFile) {
    return (
      <Text>
        <TextLink href={fileHref} download><bdi>{materialFile.fileName}</bdi></TextLink>
        {" "}
        <Text color="secondary">{formatBytes(materialFile.sizeBytes)}</Text>
      </Text>
    );
  }
  const url = materialUrl ?? "";
  return <TextLink href={url} isExternalLink>{materialHost(url)}</TextLink>;
}

/** The options chosen so far and what is wrong with them, by the question's position. */
type GivenAnswers = { version: number | null; chosen: Record<number, number>; problems: Record<number, string> };
const noAnswers: GivenAnswers = { version: null, chosen: {}, problems: {} };

/**
 * DESIGN.md pattern 4 (work queue): a training assigned to the signed-in member, opened over My work. It names the
 * material and its due date, opens the material in a new tab, and records the member's own completion for today. A
 * training that ends with questions is complete once every answer is right; the server checks them.
 */
export default function MyTrainingPeek({
  access,
  trainingId,
  fallbackTitle,
  focusKey,
  onPrevious,
  onNext,
  hasNavigation,
  onClose,
  onCompleted,
  onAccessError,
}: {
  access: WorkspaceAccess;
  trainingId: string;
  fallbackTitle: string;
  focusKey?: string | null;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onClose: () => void;
  onCompleted: (message: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const query = useQuery(myTrainingsQuery(access));
  const [error, setError] = useState<string | null>(null);
  const training = query.data?.find((item) => item.id === trainingId);
  // The answers belong to one version of the questions. Another version starts empty.
  const [given, setGiven] = useState(noAnswers);
  const version = training?.questionVersion ?? null;
  const { chosen, problems } = given.version === version ? given : noAnswers;
  const questionsRef = useRef<HTMLDivElement>(null);
  const showProblems = (next: Record<number, string>) => {
    setGiven({ version, chosen, problems: next });
    const first = Math.min(...Object.keys(next).map(Number));
    const group = questionsRef.current?.querySelectorAll('[role="radiogroup"]')[first];
    (group?.querySelector<HTMLElement>("input:checked") ?? group?.querySelector<HTMLElement>("input"))?.focus();
  };
  const failed = (failure: unknown, fallback: string) => {
    if (failure instanceof ControlScopeError || isAuthError(failure)) {
      onAccessError(failure);
      return;
    }
    const code = apiErrorCode(failure);
    if (code === "training_questions_changed" || code === "training_questions_unanswered") {
      setError(t("myTrainingPeek.questionsChanged"));
      void query.refetch();
      return;
    }
    setError(isNotFoundError(failure) ? t("myTrainingPeek.assignmentRemoved") : fallback);
  };
  const complete = useMutation({
    mutationFn: (signal: AbortSignal) => completeMyTraining(access, trainingId, withRequestTimeout(signal)),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: peopleKeys.mine(access), exact: true });
      onCompleted(t("myTrainingPeek.trainingMarkedComplete"));
    },
    onError: (failure) => failed(failure, t("myTrainingPeek.couldNotRecordTheCompletionTryAgain")),
  });
  const check = useMutation({
    mutationFn: ({ version, answers, signal }: { version: number; answers: number[]; signal: AbortSignal }) =>
      answerMyTraining(access, trainingId, version, answers, withRequestTimeout(signal)),
    onSuccess: ({ wrong }) => {
      if (wrong.length > 0) {
        showProblems(Object.fromEntries(wrong.map((at) => [at, t("myTrainingPeek.wrongAnswer")])));
        return;
      }
      void queryClient.invalidateQueries({ queryKey: peopleKeys.mine(access), exact: true });
      onCompleted(t("myTrainingPeek.trainingMarkedComplete"));
    },
    onError: (failure) => failed(failure, t("myTrainingPeek.couldNotCheckYourAnswers")),
  });

  function finish() {
    if (!training) return;
    setError(null);
    if (version === null) {
      complete.mutate(new AbortController().signal);
      return;
    }
    const missing = training.questions.flatMap((_, at) => chosen[at] === undefined ? [[at, t("myTrainingPeek.chooseAnswer")]] : []);
    if (missing.length > 0) {
      showProblems(Object.fromEntries(missing));
      return;
    }
    check.mutate({ version, answers: training.questions.map((_, at) => chosen[at] ?? 0), signal: new AbortController().signal });
  }

  const unavailable = query.isError && (query.error instanceof ControlScopeError || isAuthError(query.error));
  const missing = query.isSuccess && !training;
  const open = training && training.state !== "complete" && training.state !== "excluded";

  return (
    <PeekPanel
      title={training?.title ?? fallbackTitle}
      subtitle={training ? t("myTrainingPeek.trainingMaterial", { material: materialLabels[training.materialKind] }) : t("myTrainingPeek.training")}
      isOpen
      wholeTimes
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={focusKey}
      footer={training && (open || training.materialKind !== "text") ? (
        <>
          {training.materialKind === "text" ? null : training.materialFile ? (
            <Button
              label={t("myTrainingPeek.downloadMaterial")}
              variant={open ? "secondary" : "primary"}
              href={myTrainingMaterialHref(training.id)}
            />
          ) : (
            <Button
              label={training.materialKind === "video" ? t("myTrainingPeek.watchTraining") : t("myTrainingPeek.openTraining")}
              variant={open ? "secondary" : "primary"}
              href={training.materialUrl ?? ""}
              target="_blank"
              rel="noopener noreferrer"
            />
          )}
          {open && (
            <Button
              label={version === null ? t("myTrainingPeek.markAsCompleted") : t("myTrainingPeek.checkAnswers")}
              variant="primary"
              isLoading={complete.isPending || check.isPending}
              onClick={finish}
            />
          )}
        </>
      ) : undefined}
    >
      {query.isPending ? (
        <PeekSkeleton label={t("myTrainingPeek.loadingTraining")} />
      ) : unavailable || missing ? (
        <PageFailure
          kind="denied"
          title={t("myTrainingPeek.assignmentRemoved")}
          description={t("myTrainingPeek.missingAssignmentHint")}
        />
      ) : query.isError || !training ? (
        <PageFailure
          kind="load"
          title={t("myTrainingPeek.couldNotLoadTheTraining")}
          isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()}
        />
      ) : (
        <>
          <ContentStack>
            {error && <Banner status="error" title={error} />}
            <Facts placement="peek">
              <MetadataListItem label={t("myTrainingPeek.status")}>
                {training.state === "complete" && training.completedOn
                  ? <PeopleStatus kind="training" state="complete" detail={<>{t("myTrainingPeek.on")} <DateText value={training.completedOn} /></>} />
                  : <PeopleStatus kind="training" state={training.state} />}
              </MetadataListItem>
              {training.dueOn && (
                <MetadataListItem label={training.state === "complete" ? t("myTrainingPeek.dueAgain") : t("myTrainingPeek.due")}>
                  <Text><DateText value={training.dueOn} /></Text>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("myTrainingPeek.repeats")}>
                <Text>{renewalText(training.renewalMonths)}</Text>
              </MetadataListItem>
              {training.materialKind !== "text" && (
                <MetadataListItem label={t("myTrainingPeek.material")}>
                  <MaterialLink materialUrl={training.materialUrl} materialFile={training.materialFile}
                    fileHref={myTrainingMaterialHref(training.id)} />
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>
          {training.description && (
            <PeekBlock title={training.materialKind === "text" ? t("catalogue.lesson") : t("myTrainingPeek.instructions")}>
              <WrittenText>{training.description}</WrittenText>
            </PeekBlock>
          )}
          {open && training.questions.length > 0 && (
            <PeekBlock title={t("myTrainingPeek.questions")}>
              <ContentStack containerRef={questionsRef}>
                {training.questions.map((item, at) => (
                  <RadioList
                    key={at}
                    label={item.question}
                    value={chosen[at] === undefined ? "" : String(chosen[at])}
                    isDisabled={check.isPending}
                    status={problems[at] ? { type: "error", message: problems[at] } : undefined}
                    onChange={(value) => {
                      const { [at]: _, ...others } = problems;
                      setGiven({ version, chosen: { ...chosen, [at]: Number(value) }, problems: others });
                    }}
                  >
                    {item.options.map((option, position) => (
                      <RadioListItem key={option} value={String(position)} label={option} align="first-line" />
                    ))}
                  </RadioList>
                ))}
              </ContentStack>
            </PeekBlock>
          )}
        </>
      )}
    </PeekPanel>
  );
}

/** The site the material lives on, as a short link label: `www.youtube.com`. */
export function materialHost(url: string): string {
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}
