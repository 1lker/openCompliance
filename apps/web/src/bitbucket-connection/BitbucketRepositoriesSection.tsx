import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { DateText } from "../ui/DateText";
import { Actions, Facts, InlineFacts, InlineRow, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  MAX_REASON_CHARS,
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
  if (isPrivate === true) return "Private";
  if (isPrivate === false) return "Public";
  return "Visibility unknown";
}

function repoSummaryMeta(repositories: readonly BitbucketRepositoryView[]): string | undefined {
  if (repositories.length === 0) return undefined;
  const selected = repositories.filter((repo) => repo.decision === "selected").length;
  const outOfScope = repositories.filter((repo) => repo.decision === "out_of_scope").length;
  const undecided = repositories.length - selected - outOfScope;
  const parts: string[] = [];
  if (selected > 0) parts.push(`${selected} selected`);
  if (outOfScope > 0) parts.push(`${outOfScope} out of scope`);
  if (undecided > 0) parts.push(`${undecided} undecided`);
  return parts.join(" · ");
}

function NotCoveredTag({ item }: { item: BitbucketRepositoryNotCovered | undefined }) {
  if (!item) return null;
  const detail = item.change === "renamed" && item.previousName
    ? <>Previously <MachineText type="supporting">{item.previousName}</MachineText></>
    : item.change === "not_listed_for_token"
      ? "Not listed for this token"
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
  const notCoveredById = new Map(notCovered.map((item) => [item.repositoryUuid, item]));

  const nameCell = (repo: BitbucketRepositoryView) => {
    const attention = notCoveredById.get(repo.repositoryUuid);
    return (
      <TightStack>
        <MachineText>{repo.fullName}</MachineText>
        <InlineFacts
          items={[
            visibilityLabel(repo.isPrivate),
            repo.mainBranch ? `Main branch: ${repo.mainBranch}` : null,
            !repo.accessible ? "Not listed for this token" : null,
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
              ? <>Production branch: <MachineText type="supporting">{repo.productionBranch}</MachineText></>
              : "Production branch not confirmed"
            : undefined
        }
      />
      {repo.decision === "out_of_scope" && repo.outOfScopeReason && (
        <Text type="supporting" color="secondary">{repo.outOfScopeReason}</Text>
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
        label: repo.decision ? "Change decision" : "Decide repository",
        isDisabled: busy,
        onClick: () => onDecide(repo),
      },
    ];
    if (repo.decision === "selected") {
      items.push(
        {
          label: "Record retrospective approval",
          isDisabled: busy,
          onClick: () => onRecordRetrospectiveApproval(repo),
        },
        {
          label: "Record manual evidence",
          isDisabled: busy,
          onClick: () => onRecordManualEvidence(repo),
        },
      );
    }
    return (
      <MoreMenu
        label={`Actions for ${repo.fullName}`}
        alignment="end"
        isDisabled={busy}
        items={items}
      />
    );
  };

  const narrowColumns: TableColumn<BitbucketRepositoryView>[] = [
    {
      key: "repository",
      header: "Repository",
      width: proportional(1),
      renderCell: (repo) => (
        <TightStack>
          {canManage ? (
            <InlineRow justify="between" vAlign="start">
              {nameCell(repo)}
              {rowMenu(repo)}
            </InlineRow>
          ) : nameCell(repo)}
          {decisionCell(repo)}
        </TightStack>
      ),
    },
  ];

  const columns: TableColumn<BitbucketRepositoryView>[] = [
    {
      key: "repository",
      header: "Repository",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: nameCell,
    },
    {
      key: "decision",
      header: "Decision",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: decisionCell,
    },
    ...(canManage
      ? [
        {
          key: "actions",
          header: "Actions",
          width: pixel(72),
          renderCell: (repo: BitbucketRepositoryView) => <Actions align="end">{rowMenu(repo)}</Actions>,
        },
      ]
      : []),
  ];

  return (
    <Region
      title="Repositories"
      meta={repoSummaryMeta(repositories)}
      description="Repositories discovered in this Bitbucket Cloud workspace. Select each in-scope repository with its confirmed production branch, or mark it out of scope with a reason."
    >
      {repositories.length === 0 ? (
        <EmptyState
          headingLevel={3}
          isCompact
          title="No repositories discovered"
          description="Connect a Bitbucket Cloud workspace and run collection to list its repositories."
        />
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Bitbucket Cloud repositories"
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
  const initialDecision: BitbucketRepositoryDecision | "" = repository.decision ?? "";
  const initialBranch = repository.productionBranch ?? repository.mainBranch ?? "";
  const initialReason = repository.outOfScopeReason ?? "";

  const [decision, setDecision] = useState<BitbucketRepositoryDecision | "">(initialDecision);
  const [productionBranch, setProductionBranch] = useState(initialBranch);
  const [reason, setReason] = useState(initialReason);
  const [submitted, setSubmitted] = useState(false);

  const trimmedBranch = productionBranch.trim();
  const trimmedReason = reason.trim();
  const reasonChars = [...trimmedReason].length;

  const branchError = decision === "selected" && trimmedBranch.length > 0 && !isValidBranchName(trimmedBranch)
    ? "Enter a valid Git branch name without spaces or '..'."
    : undefined;

  const reasonError = decision === "out_of_scope"
    ? reasonChars === 0
      ? "Enter a reason for marking this repository out of scope."
      : reasonChars > MAX_REASON_CHARS
        ? `Use up to ${MAX_REASON_CHARS.toLocaleString("en-US")} characters.`
        : undefined
    : undefined;

  const disabledReason = decision === ""
    ? "Choose a scope decision."
    : branchError ?? reasonError;

  const dirty = decision !== initialDecision
    || (decision === "selected" && trimmedBranch !== (repository.productionBranch ?? repository.mainBranch ?? "").trim())
    || (decision === "out_of_scope" && trimmedReason !== initialReason.trim());

  const submitLabel = decision === "selected"
    ? "Select repository"
    : decision === "out_of_scope"
      ? "Mark out of scope"
      : "Save decision";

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
      title="Decide repository"
      subtitle={`Saves your scope decision for ${repository.fullName}. Decisions are recorded in Activity.`}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={dirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      {notCovered && <Text color="secondary">{notCovered.detail}</Text>}
      <Facts placement="peek">
        <MetadataListItem label="Repository">
          <MachineText>{repository.fullName}</MachineText>
        </MetadataListItem>
        <MetadataListItem label="Visibility">
          {visibilityLabel(repository.isPrivate)}
        </MetadataListItem>
        {repository.mainBranch && (
          <MetadataListItem label="Main branch">
            <MachineText>{repository.mainBranch}</MachineText>
          </MetadataListItem>
        )}
      </Facts>
      <RadioList
        label="Decision"
        value={decision}
        isDisabled={busy}
        onChange={(value) => setDecision(value as BitbucketRepositoryDecision)}
      >
        <RadioListItem
          value="selected"
          label="Select repository (in scope)"
          description="Collect pull request approvals, visibility, and manual branch evidence for this repository."
        />
        <RadioListItem
          value="out_of_scope"
          label="Mark out of scope"
          description="Exclude this repository from compliance checks and record why."
        />
      </RadioList>
      {decision === "selected" && (
        <TextInput
          label="Production branch"
          isOptional
          description="Confirmed branch name evaluated for merged pull request approvals and branch restrictions."
          value={productionBranch}
          onChange={setProductionBranch}
          isDisabled={busy}
          status={submitted && branchError ? { type: "error", message: branchError } : undefined}
        />
      )}
      {decision === "out_of_scope" && (
        <TextArea
          label="Reason"
          description={`Up to ${MAX_REASON_CHARS.toLocaleString("en-US")} characters.`}
          value={reason}
          onChange={setReason}
          rows={3}
          maxLength={MAX_REASON_CHARS}
          isDisabled={busy}
          status={submitted && reasonError ? { type: "error", message: reasonError } : undefined}
        />
      )}
    </FormDrawer>
  );
}
