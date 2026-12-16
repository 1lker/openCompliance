import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { codePointLength } from "../shared/decoders";
import { SHORT_REASON_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { Actions, EmptyState, Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  isValidBranchName,
  type BitbucketDecideRepositoryRequest,
  type BitbucketNotCoveredChange,
  type BitbucketRepositoryDecision,
  type BitbucketRepositoryNotCovered,
  type BitbucketRepositoryView,
} from "./transport";

const NOT_COVERED_STATE: Record<BitbucketNotCoveredChange, "undecided" | "no_longer_accessible" | "renamed"> = {
  undecided: "undecided",
  not_listed_for_token: "no_longer_accessible",
  renamed: "renamed",
};

function visibilityLabel(isPrivate: boolean | null): string {
  if (isPrivate === true) return connectorText("providers.bitbucket.private");
  if (isPrivate === false) return connectorText("providers.bitbucket.public");
  return connectorText("providers.bitbucket.visibilityUnknown");
}

function repoSummaryMeta(repositories: readonly BitbucketRepositoryView[]): string | undefined {
  if (repositories.length === 0) return undefined;
  const selected = repositories.filter((repo) => repo.decision === "selected").length;
  const outOfScope = repositories.filter((repo) => repo.decision === "out_of_scope").length;
  const undecided = repositories.length - selected - outOfScope;
  const parts: string[] = [];
  if (selected > 0) parts.push(connectorText("providers.bitbucket.selected", { v0: selected }));
  if (outOfScope > 0) parts.push(connectorText("providers.bitbucket.outOfScope2", { v0: outOfScope }));
  if (undecided > 0) parts.push(connectorText("providers.bitbucket.undecided", { v0: undecided }));
  return parts.join(" · ");
}

function NotCoveredTag({ item }: { item: BitbucketRepositoryNotCovered | undefined }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (!item) return null;
  const detail = item.change === "renamed" && item.previousName
    ? <>{tProvider("providers.common.previously2")} <MachineText type="supporting">{item.previousName}</MachineText></>
    : item.change === "not_listed_for_token"
      ? tProvider("providers.bitbucket.notListedForThisToken")
      : undefined;
  return <LifecycleText kind="repository_change" state={NOT_COVERED_STATE[item.change]} detail={detail} />;
}

/**
 * Displays every Bitbucket Cloud repository discovered in the workspace along with its scope
 * decision, production branch, and attention status from `notCovered`.
 */
export function BitbucketRepositoriesSection({
  repositories,
  notCovered,
  canManage,
  busy,
  onDecide,
  onRecordRetrospectiveApproval,
  onRecordManualEvidence,
}: {
  repositories: readonly BitbucketRepositoryView[];
  notCovered: readonly BitbucketRepositoryNotCovered[];
  canManage: boolean;
  busy: boolean;
  onDecide: (repository: BitbucketRepositoryView) => void;
  onRecordRetrospectiveApproval: (repository: BitbucketRepositoryView) => void;
  onRecordManualEvidence: (repository: BitbucketRepositoryView) => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const notCoveredById = new Map(notCovered.map((item) => [item.repositoryUuid, item]));

  const nameCell = (repo: BitbucketRepositoryView) => {
    const attention = notCoveredById.get(repo.repositoryUuid);
    return (
      <TightStack>
        <MachineText>{repo.fullName}</MachineText>
        <InlineFacts
          items={[
            visibilityLabel(repo.isPrivate),
            repo.mainBranch ? tProvider("providers.bitbucket.mainBranch", { v0: repo.mainBranch }) : null,
            !repo.accessible ? tProvider("providers.bitbucket.notListedForThisToken") : null,
          ]}
        />
        {attention && attention.change !== "undecided" && <NotCoveredTag item={attention} />}
      </TightStack>
    );
  };

  const decisionCell = (repo: BitbucketRepositoryView) => (
    <TightStack>
      <LifecycleText
        kind="repository"
        state={repo.decision ?? "undecided"}
        detail={
          repo.decision === "selected"
            ? repo.productionBranch
              ? <>{tProvider("providers.bitbucket.productionBranch3")} <MachineText type="supporting">{repo.productionBranch}</MachineText></>
              : tProvider("providers.bitbucket.productionBranchNotConfirmed")
            : undefined
        }
      />
      {repo.decision === "out_of_scope" && repo.outOfScopeReason && (
        <Text color="secondary">{repo.outOfScopeReason}</Text>
      )}
      {repo.decidedBy && (
        <Person
          person={repo.decidedBy}
          inline
          size="supporting"
          secondary={repo.decidedAt ? <DateText value={repo.decidedAt} /> : undefined}
        />
      )}
    </TightStack>
  );

  const rowMenu = (repo: BitbucketRepositoryView) => {
    const items: DropdownMenuOption[] = [
      {
        label: repo.decision ? tProvider("providers.common.changeDecision") : tProvider("providers.common.decideRepository"),
        isDisabled: busy,
        onClick: () => onDecide(repo),
      },
    ];
    if (repo.decision === "selected") {
      items.push(
        {
          label: tProvider("providers.common.recordRetrospectiveApproval"),
          isDisabled: busy,
          onClick: () => onRecordRetrospectiveApproval(repo),
        },
        {
          label: tProvider("providers.bitbucket.recordManualEvidence"),
          isDisabled: busy,
          onClick: () => onRecordManualEvidence(repo),
        },
      );
    }
    return (
      <MoreMenu
        label={tProvider("providers.common.actionsFor", { v0: repo.fullName })}
        alignment="end"
        isDisabled={busy}
        items={items}
      />
    );
  };

  const actionsColumn: TableColumn<BitbucketRepositoryView> = {
    key: "actions",
    header: tProvider("providers.common.actions"),
    width: pixel(96),
    align: "end",
    renderCell: (repo) => <Actions align="end">{rowMenu(repo)}</Actions>,
  };

  const narrowColumns: TableColumn<BitbucketRepositoryView>[] = [
    {
      key: "repository",
      header: tProvider("providers.common.repository"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (repo) => (
        <TightStack>
          {nameCell(repo)}
          {decisionCell(repo)}
        </TightStack>
      ),
    },
    ...(canManage ? [actionsColumn] : []),
  ];

  const columns: TableColumn<BitbucketRepositoryView>[] = [
    {
      key: "repository",
      header: tProvider("providers.common.repository"),
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: nameCell,
    },
    {
      key: "decision",
      header: tProvider("providers.common.decision"),
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: decisionCell,
    },
    ...(canManage ? [actionsColumn] : []),
  ];

  return (
    <Region
      title={tProvider("providers.common.repositories")}
      meta={repoSummaryMeta(repositories)}
      description={tProvider("providers.bitbucket.repositoriesDiscoveredInThisBitbucketCloudWorkspaceSelect")}
    >
      {repositories.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={tProvider("providers.bitbucket.connectABitbucketCloudWorkspaceAndRunCollection")}
        >
          {tProvider("providers.bitbucket.noRepositoriesDiscovered")}
        </EmptyState>
      ) : (
        <RegisterTable
          kind="records"
          aria-label={tProvider("providers.bitbucket.bitbucketCloudRepositories")}
          data={repositories}
          idKey="repositoryUuid"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
    </Region>
  );
}

/**
 * Form drawer for deciding whether a Bitbucket Cloud repository is in scope (with its confirmed
 * production branch) or out of scope (with a recorded reason).
 */
export function RepositoryDecisionDrawer({
  repository,
  notCovered,
  busy,
  error,
  onSave,
  onClose,
}: {
  repository: BitbucketRepositoryView;
  notCovered?: BitbucketRepositoryNotCovered;
  busy: boolean;
  error: string;
  onSave: (input: BitbucketDecideRepositoryRequest) => void;
  onClose: () => void;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const initialDecision: BitbucketRepositoryDecision | "" = repository.decision ?? "";
  const initialBranch = repository.productionBranch ?? repository.mainBranch ?? "";
  const initialReason = repository.outOfScopeReason ?? "";

  const [decision, setDecision] = useState<BitbucketRepositoryDecision | "">(initialDecision);
  const [productionBranch, setProductionBranch] = useState(initialBranch);
  const [reason, setReason] = useState(initialReason);
  const [submitted, setSubmitted] = useState(false);

  const trimmedBranch = productionBranch.trim();
  const trimmedReason = reason.trim();
  const reasonChars = codePointLength(trimmedReason);

  const branchError = decision === "selected" && trimmedBranch.length > 0 && !isValidBranchName(trimmedBranch)
    ? tProvider("providers.bitbucket.enterAValidGitBranchNameWithoutSpaces")
    : undefined;

  const reasonError = decision === "out_of_scope"
    ? reasonChars === 0
      ? tProvider("providers.common.enterAReasonForMarkingThisRepositoryOut")
      : reasonChars > SHORT_REASON_MAX
        ? tProvider("providers.common.useUpToCharacters", { v0: formatNumber(SHORT_REASON_MAX) })
        : undefined
    : undefined;

  const disabledReason = decision === ""
    ? tProvider("providers.bitbucket.chooseAScopeDecision")
    : branchError ?? reasonError;

  const dirty = decision !== initialDecision
    || (decision === "selected" && trimmedBranch !== (repository.productionBranch ?? repository.mainBranch ?? "").trim())
    || (decision === "out_of_scope" && trimmedReason !== initialReason.trim());

  const submitLabel = decision === "selected"
    ? tProvider("providers.common.selectRepository")
    : decision === "out_of_scope"
      ? tProvider("providers.common.markOutOfScope")
      : tProvider("providers.common.saveDecision");

  function handleSubmit() {
    setSubmitted(true);
    if (busy || disabledReason || decision === "") return;
    if (decision === "selected") {
      onSave({
        decision: "selected",
        productionBranch: trimmedBranch.length > 0 ? trimmedBranch : null,
      });
    } else {
      onSave({
        decision: "out_of_scope",
        outOfScopeReason: trimmedReason,
      });
    }
  }

  return (
    <FormDrawer
      isOpen
      title={tProvider("providers.common.decideRepository")}
      subtitle={tProvider("providers.bitbucket.savesYourScopeDecisionForDecisionsAreRecorded", { v0: repository.fullName })}
      size="wide"
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={dirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      {notCovered && <Text color="secondary">{notCovered.detail}</Text>}
      <Facts placement="stack">
        <MetadataListItem label={tProvider("providers.common.repository")}>
          <MachineText>{repository.fullName}</MachineText>
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.bitbucket.visibility")}>
          {visibilityLabel(repository.isPrivate)}
        </MetadataListItem>
        {repository.mainBranch && (
          <MetadataListItem label={tProvider("providers.bitbucket.mainBranch2")}>
            <MachineText>{repository.mainBranch}</MachineText>
          </MetadataListItem>
        )}
      </Facts>
      <RadioList
        label={tProvider("providers.common.decision")}
        value={decision}
        isDisabled={busy}
        onChange={(value) => setDecision(value as BitbucketRepositoryDecision)}
      >
        <RadioListItem
          value="selected"
          label={tProvider("providers.bitbucket.selectRepositoryInScope")}
          description={tProvider("providers.bitbucket.collectPullRequestApprovalsVisibilityAndManualBranch")}
        />
        <RadioListItem
          value="out_of_scope"
          label={tProvider("providers.common.markOutOfScope")}
          description={tProvider("providers.bitbucket.excludeThisRepositoryFromComplianceChecksAndRecord")}
        />
      </RadioList>
      {decision === "selected" && (
        <TextInput
          label={tProvider("providers.common.productionBranch")}
          isOptional
          description={tProvider("providers.bitbucket.confirmedBranchNameEvaluatedForMergedPullRequest")}
          value={productionBranch}
          onChange={setProductionBranch}
          isDisabled={busy}
          status={submitted && branchError ? { type: "error", message: branchError } : undefined}
        />
      )}
      {decision === "out_of_scope" && (
        <TextArea
          label={tProvider("providers.common.reason")}
          description={tProvider("providers.common.upToCharacters", { v0: formatNumber(SHORT_REASON_MAX) })}
          value={reason}
          onChange={setReason}
          rows={3}
          maxLength={SHORT_REASON_MAX}
          isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      )}
    </FormDrawer>
  );
}
