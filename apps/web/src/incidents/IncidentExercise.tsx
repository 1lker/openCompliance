import { Button } from "@astryxdesign/core/Button";
import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { formatCount } from "../i18n/incidents-actions-registers";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { workspaceHref } from "../routes/paths";
import { formatMinutes } from "../shared/duration";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  DetailRegion,
  EmptyState,
  type FactItem,
  Facts,
  ItemLines,
  NestedWorkItemRow,
  Notice,
  ProseMeasure,
  Region,
  Rows,
  StatTile,
  TileGrid,
} from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { EXERCISE_TYPE_LABELS, exerciseCloseBlocker, isUnanswered, missedTarget } from "./exercise";
import type { IncidentDetail, RecoveryResult } from "./types";
import { documentName } from "../shared/documentName";

/** One recovery objective as a tile: the measured result large, the target beside it and whether it was met. */
function ObjectiveTile({ label, result }: { label: string; result: RecoveryResult }) {
  const { t } = useTranslation("incidents-actions-registers");
  const target = result.targetMinutes !== null
    ? t("targetOf", { value: formatMinutes(result.targetMinutes) })
    : t("noTargetSet");
  if (result.measuredMinutes !== null) {
    return (
      <StatTile
        label={label}
        value={formatMinutes(result.measuredMinutes)}
        unit={t("measuredUnit")}
        facts={[
          result.met === null
            ? target
            : result.met
              ? <StatusMark key="met" form="done" label={t("targetMet")} detail={target} size="supporting" />
              : <StatusMark key="met" form="failure" label={t("targetMissed")} detail={target} size="supporting" />,
        ]}
      />
    );
  }
  return (
    <StatTile
      label={label}
      value={<Text color="secondary">{result.notMeasuredReason ? t("notMeasured") : t("noResultYet")}</Text>}
      facts={[
        isUnanswered(result)
          ? <StatusMark key="need" form="attention" label={t("neededToClose")} detail={target} size="supporting" />
          : target,
      ]}
    />
  );
}

/**
 * The Exercise tab of an incident record marked as an exercise: what was rehearsed, the recovery objectives with
 * their measured results, the restore proof and the approval. Corrective actions are the record's follow-up items,
 * on Details.
 */
export function ExerciseTab({
  incident,
  memberId,
  canManage,
  redacted,
  onEditRecord,
  onApprove,
  onEditLinks,
}: {
  incident: IncidentDetail;
  memberId: string;
  canManage: boolean;
  /** The reader sees a redacted record: the restore output and what was restored are withheld. */
  redacted: boolean;
  onEditRecord: () => void;
  onApprove: () => void;
  onEditLinks: () => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const exercise = incident.exercise ?? null;
  const isClosed = incident.state === "closed";
  const canEdit = canManage && !isClosed;

  if (!exercise) {
    return (
      <EmptyState
        variant="first-use"
        headingLevel={2}
        hint={isClosed ? undefined : t("theExerciseCannotCloseWithoutItsRecord")}
        action={canEdit ? <Button label={t("addExerciseRecord")} variant="secondary" onClick={onEditRecord} /> : undefined}
      >
        {t("noExerciseRecordYet")}
      </EmptyState>
    );
  }

  const blocker = exerciseCloseBlocker(exercise);
  const openFollowUps = incident.followUpItems.length;
  const needsCorrectiveAction = missedTarget(exercise) && openFollowUps === 0;
  const isOwner = incident.owner?.id === memberId;

  const { process } = exercise;
  const recordFacts: FactItem[] = [
    ...(process ? [{
      label: t("rehearsedProcess"),
      value: canManage
        ? <TextLink href={workspaceHref("governance", { tab: "business-impact", record: process.id })}>{process.title}</TextLink>
        : <Text>{process.title}</Text>,
    }] : []),
    { label: t("exerciseTypeLabel"), value: <Text>{EXERCISE_TYPE_LABELS[exercise.exerciseType]}</Text> },
    { label: t("exerciseStart"), value: <DateText value={exercise.startedAt} withTime /> },
    ...(exercise.endedAt ? [{ label: t("exerciseEnd"), value: <DateText value={exercise.endedAt} withTime /> }] : []),
    ...(exercise.participants.length > 0 ? [{
      label: t("participants"),
      value: <ItemLines>{exercise.participants.map((name) => <Text key={name}>{name}</Text>)}</ItemLines>,
    }] : []),
  ];

  const reasons: FactItem[] = [
    ...(exercise.recoveryTime.notMeasuredReason ? [{
      label: t("recoveryTimeNotMeasured"),
      value: <WrittenText>{exercise.recoveryTime.notMeasuredReason}</WrittenText>,
    }] : []),
    ...(exercise.recoveryPoint.notMeasuredReason ? [{
      label: t("recoveryPointNotMeasured"),
      value: <WrittenText>{exercise.recoveryPoint.notMeasuredReason}</WrittenText>,
    }] : []),
  ];

  const hasProof = Boolean(exercise.restoredSummary || exercise.restoreVerificationOutput)
    || incident.linkedDocuments.length > 0;

  return (
    <>
      {!isClosed && (blocker === "results" || needsCorrectiveAction) && (
        <Notice
          status="warning"
          title={blocker === "results" ? t("aTargetHasNoMeasuredResult") : t("aTargetWasMissed")}
          description={blocker === "results"
            ? t("enterTheResultOrWhyItWasNotMeasuredBeforeClosing")
            : t("addACorrectiveActionWhenYouCloseTheExercise")}
          action={canEdit && blocker === "results"
            ? <Button label={t("enterResults")} variant="secondary" onClick={onEditRecord} />
            : undefined}
        />
      )}

      <Region
        title={t("recoveryObjectives")}
        actions={canEdit ? <Button label={t("editExerciseRecord")} variant="secondary" onClick={onEditRecord} /> : undefined}
      >
        <ContentStack>
          <TileGrid maxColumns={2} aria-label={t("recoveryObjectives")}>
            <ObjectiveTile label={t("recoveryTimeRto")} result={exercise.recoveryTime} />
            <ObjectiveTile label={t("recoveryPointRpo")} result={exercise.recoveryPoint} />
          </TileGrid>
          {reasons.length > 0 && <ProseMeasure><Facts placement="stack" items={reasons} /></ProseMeasure>}
        </ContentStack>
      </Region>

      <DetailRegion title={t("scenario")}>
        <WrittenText>{exercise.scenario}</WrittenText>
      </DetailRegion>

      <Region title={t("exercise")}>
        <Facts placement="page" items={recordFacts} />
      </Region>

      <Region
        title={t("restoreProof")}
        actions={canEdit ? <Button label={t("linkEvidence")} variant="secondary" onClick={onEditLinks} /> : undefined}
      >
        {hasProof ? (
          <ProseMeasure>
            <Facts
              placement="stack"
              items={[
                ...(exercise.restoredSummary ? [{
                  label: t("whatWasRestored"),
                  value: <WrittenText>{exercise.restoredSummary}</WrittenText>,
                }] : []),
                ...(exercise.restoreVerificationOutput ? [{
                  label: t("restoreVerificationOutput"),
                  value: <CodeBlock code={exercise.restoreVerificationOutput} isWrapped />,
                }] : []),
                ...(incident.linkedDocuments.length > 0 ? [{
                  label: t("linkedEvidence"),
                  value: (
                    <ItemLines>
                      {incident.linkedDocuments.map((doc) => (
                        canManage ? (
                          <Link
                            key={doc.id}
                            href={workspaceHref("evidence", { section: "documents", document: doc.id })}
                            color="inherit"
                          >
                            {documentName(doc.title)}
                          </Link>
                        ) : (
                          <Text key={doc.id}>{documentName(doc.title)}</Text>
                        )
                      ))}
                    </ItemLines>
                  ),
                }] : []),
              ]}
            />
          </ProseMeasure>
        ) : (
          <Text color="secondary">{redacted ? t("redactedForAuditReview") : t("noRestoreProofYet")}</Text>
        )}
      </Region>

      {incident.followUpItems.length > 0 && (
        <Region
          title={t("correctiveActions")}
          meta={t("item", { count: incident.followUpItems.length, length: formatCount(incident.followUpItems.length) })}
        >
          <Rows aria-label={t("correctiveActions")}>
            {incident.followUpItems.map((item) => (
              <ListItem
                key={item.id}
                label={<Text>{item.title}</Text>}
                description={(
                  <NestedWorkItemRow
                    state={<RegisterLifecycle kind="treatment_item" state={item.status} />}
                    person={<Person person={item.owner} secondary={t("owner")} operator={item.ownerActive ? undefined : false} inline />}
                    due={item.status === "open"
                      ? <DueText date={item.dueOn} state={item.overdue ? "overdue" : "none"} prefix={t("due")} />
                      : undefined}
                  />
                )}
              />
            ))}
          </Rows>
        </Region>
      )}

      <Region
        title={t("approval")}
        actions={canManage && isClosed && !exercise.approval && !isOwner
          ? <Button label={t("approveExercise")} variant="primary" onClick={onApprove} />
          : undefined}
      >
        {exercise.approval ? (
          <Facts
            placement="page"
            items={[
              { label: t("approvedBy"), value: <Person person={exercise.approval.approvedBy} /> },
              { label: t("approvedOn"), value: <DateText value={exercise.approval.approvedAt} withTime /> },
              ...(exercise.approval.note ? [{
                label: t("approvalNote"),
                value: <WrittenText>{exercise.approval.note}</WrittenText>,
              }] : []),
            ]}
          />
        ) : (
          <Text color="secondary">
            {!isClosed
              ? t("approvalOpensOnceTheExerciseIsClosed")
              : isOwner
                ? t("someoneOtherThanTheOwnerApproves")
                : t("waitingForApproval")}
          </Text>
        )}
      </Region>
    </>
  );
}
