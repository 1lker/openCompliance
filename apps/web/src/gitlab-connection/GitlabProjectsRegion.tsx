import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { Actions, Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  normalizeProjectDecision,
  projectGroupPath,
  type GitlabDecideProjectRequest,
  type GitlabProjectRecord,
} from "./transport";

type DecisionChoice = "selected" | "out_of_scope";

function initialDecision(project: GitlabProjectRecord): DecisionChoice | "" {
  const normalized = normalizeProjectDecision(project.decision);
  return normalized === "undecided" ? "" : normalized;
}

function branchLabel(project: GitlabProjectRecord): { name: string | null; note: string } {
  const override = project.productionBranch?.trim() || null;
  const fallback = project.defaultBranch?.trim() || null;
  if (override && override !== fallback) {
    return { name: override, note: fallback ? `Override (default ${fallback})` : "Production branch override" };
  }
  if (override) return { name: override, note: "Default branch" };
  if (fallback) return { name: fallback, note: "Default branch" };
  return { name: null, note: "Unset on GitLab" };
}

export function GitlabProjectsRegion({
  projects,
  connected,
  canDecide,
  busy,
  onDecide,
}: {
  projects: readonly GitlabProjectRecord[];
  connected: boolean;
  canDecide: boolean;
  busy: boolean;
  onDecide: (project: GitlabProjectRecord) => void;
}) {
  const groups = new Set(projects.map((project) => projectGroupPath(project.pathWithNamespace)));
  const selectedCount = projects.filter((project) => project.decision === "selected").length;
  const outOfScopeCount = projects.filter((project) => project.decision === "out_of_scope").length;
  const undecidedCount = projects.length - selectedCount - outOfScopeCount;

  const meta = projects.length > 0
    ? `${groups.size} ${groups.size === 1 ? "group" : "groups"} · ${selectedCount} of ${projects.length} selected`
    : undefined;

  const rowMenu = (project: GitlabProjectRecord) => {
    const decided = normalizeProjectDecision(project.decision) !== "undecided";
    return (
      <MoreMenu
        label={`Actions for ${project.pathWithNamespace}`}
        alignment="end"
        isDisabled={busy}
        items={[{
          label: decided ? "Change decision" : "Decide project",
          isDisabled: busy,
          onClick: () => onDecide(project),
        }]}
      />
    );
  };

  const projectCell = (project: GitlabProjectRecord) => {
    const group = projectGroupPath(project.pathWithNamespace);
    return (
      <TightStack>
        <MachineText>{project.pathWithNamespace}</MachineText>
        <InlineFacts
          items={[
            `Group ${group}`,
            !project.accessible && "Not reachable by current token",
            project.decidedAt && <>Decided <DateText value={project.decidedAt} /></>,
          ]}
        />
      </TightStack>
    );
  };

  const branchCell = (project: GitlabProjectRecord) => {
    const branch = branchLabel(project);
    return (
      <TightStack>
        {branch.name ? <MachineText>{branch.name}</MachineText> : <Text color="secondary">Not set</Text>}
        <Text type="supporting" color="secondary">{branch.note}</Text>
      </TightStack>
    );
  };

  const scopeCell = (project: GitlabProjectRecord) => {
    const state = normalizeProjectDecision(project.decision);
    return (
      <LifecycleText
        kind="repository"
        state={state}
        detail={state === "out_of_scope" ? project.outOfScopeReason ?? undefined : undefined}
      />
    );
  };

  const actionsColumn: TableColumn<GitlabProjectRecord> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    align: "end",
    renderCell: (project) => <Actions align="end">{rowMenu(project)}</Actions>,
  };

  const narrowColumns: TableColumn<GitlabProjectRecord>[] = [
    {
      key: "project",
      header: "Project",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (project) => {
        const branch = branchLabel(project);
        return (
          <TightStack>
            <MachineText>{project.pathWithNamespace}</MachineText>
            <InlineFacts
              items={[
                `Group ${projectGroupPath(project.pathWithNamespace)}`,
                branch.name ? `Branch ${branch.name}` : "No production branch",
                !project.accessible && "Not reachable",
              ]}
            />
            {scopeCell(project)}
          </TightStack>
        );
      },
    },
    ...(canDecide ? [actionsColumn] : []),
  ];

  const columns: TableColumn<GitlabProjectRecord>[] = [
    { key: "project", header: "Project", width: proportional(1.8, { minWidth: 0 }), renderCell: projectCell },
    { key: "branch", header: "Production branch", width: proportional(1.2, { minWidth: 0 }), renderCell: branchCell },
    { key: "scope", header: "Scope", width: proportional(1.2, { minWidth: 0 }), renderCell: scopeCell },
    ...(canDecide ? [actionsColumn] : []),
  ];

  return (
    <Region
      title="Groups and projects"
      meta={meta}
      description="Choose which discovered GitLab projects are in scope and which branch is checked as production. Out-of-scope projects record a reason and are skipped during collection."
    >
      {projects.length === 0 ? (
        <EmptyState
          headingLevel={3}
          isCompact
          title="No projects discovered yet"
          description={connected
            ? "Verify the GitLab connection from the connection menu to list projects visible to the server token."
            : "Connect GitLab to discover groups and projects visible to the server token."}
        />
      ) : (
        <>
          <Facts placement="page" aria-label="Project scope summary">
            <MetadataListItem label="Groups">{groups.size}</MetadataListItem>
            <MetadataListItem label="Selected">{selectedCount}</MetadataListItem>
            <MetadataListItem label="Out of scope">{outOfScopeCount}</MetadataListItem>
            <MetadataListItem label="Not decided">{undecidedCount}</MetadataListItem>
          </Facts>
          <RegisterTable
            kind="records"
            aria-label="GitLab projects"
            data={projects}
            idKey="projectId"
            verticalAlign="top"
            columns={columns}
            narrowColumns={narrowColumns}
          />
        </>
      )}
    </Region>
  );
}

function GitlabProjectDecisionDrawerInner({
  project,
  busy,
  error,
  onSave,
  onClose,
}: {
  project: GitlabProjectRecord;
  busy: boolean;
  error: string;
  onSave: (projectId: number, request: GitlabDecideProjectRequest) => void;
  onClose: () => void;
}) {
  const initialChoice = initialDecision(project);
  const initialBranch = project.productionBranch ?? "";
  const initialReason = project.outOfScopeReason ?? "";

  const [decision, setDecision] = useState<DecisionChoice | "">(initialChoice);
  const [productionBranch, setProductionBranch] = useState(initialBranch);
  const [reason, setReason] = useState(initialReason);
  const [submitted, setSubmitted] = useState(false);

  const trimmedBranch = productionBranch.trim();
  const trimmedReason = reason.trim();
  const reasonLength = codePointLength(trimmedReason);

  const disabledReason = decision === ""
    ? "Choose whether this project is selected or out of scope."
    : decision === "out_of_scope" && reasonLength === 0
      ? "Enter a reason for marking this project out of scope."
      : decision === "out_of_scope" && reasonLength > TEXT_MAX
        ? `Use ${TEXT_MAX.toLocaleString("en-US")} characters or fewer.`
        : undefined;

  const isDirty = decision !== initialChoice
    || (decision === "selected" && trimmedBranch !== initialBranch.trim())
    || (decision === "out_of_scope" && trimmedReason !== initialReason.trim());

  const submitLabel = decision === "selected"
    ? "Select project"
    : decision === "out_of_scope"
      ? "Mark out of scope"
      : "Save decision";

  function handleSubmit() {
    setSubmitted(true);
    if (busy || disabledReason || decision === "") return;
    const request: GitlabDecideProjectRequest = decision === "selected"
      ? {
        decision: "selected",
        productionBranch: trimmedBranch.length > 0 ? trimmedBranch : null,
      }
      : {
        decision: "out_of_scope",
        outOfScopeReason: trimmedReason,
      };
    onSave(project.projectId, request);
  }

  return (
    <FormDrawer
      isOpen
      title="Decide GitLab project"
      subtitle={`Verifies live token reachability and saves your decision for ${project.pathWithNamespace}.`}
      size="wide"
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <Facts placement="stack">
        <MetadataListItem label="Project">
          <MachineText>{project.pathWithNamespace}</MachineText>
        </MetadataListItem>
        <MetadataListItem label="Group">
          <MachineText>{projectGroupPath(project.pathWithNamespace)}</MachineText>
        </MetadataListItem>
        <MetadataListItem label="Default branch">
          {project.defaultBranch ? <MachineText>{project.defaultBranch}</MachineText> : "Not reported"}
        </MetadataListItem>
        <MetadataListItem label="Last seen">
          <DateText value={project.lastSeenAt} withTime />
        </MetadataListItem>
      </Facts>

      <RadioList
        label="Decision"
        value={decision}
        isDisabled={busy}
        onChange={(value) => setDecision(value as DecisionChoice)}
      >
        <RadioListItem
          value="selected"
          label="Select this project"
          description="Collect merge request approval and branch rule evidence for this project."
        />
        <RadioListItem
          value="out_of_scope"
          label="Mark out of scope"
          description="Skip this project during collection and record the reason."
        />
      </RadioList>

      {decision === "selected" && (
        <TextInput
          label="Production branch"
          isOptional
          placeholder={project.defaultBranch ?? "main"}
          description="Leave empty to use GitLab's default branch, or enter a specific production branch name."
          value={productionBranch}
          onChange={setProductionBranch}
          isDisabled={busy}
        />
      )}

      {decision === "out_of_scope" && (
        <TextArea
          label="Out-of-scope reason"
          description={`Up to ${TEXT_MAX.toLocaleString("en-US")} characters.`}
          value={reason}
          onChange={setReason}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={submitted && disabledReason ? { type: "error", message: disabledReason } : undefined}
        />
      )}
    </FormDrawer>
  );
}

/** Selects a GitLab project with an optional production branch override, or marks it out of scope with a reason. */
export function GitlabProjectDecisionDrawer({
  project,
  busy,
  error,
  onSave,
  onClose,
}: {
  project: GitlabProjectRecord | null;
  busy: boolean;
  error: string;
  onSave: (projectId: number, request: GitlabDecideProjectRequest) => void;
  onClose: () => void;
}) {
  return (
    <OverlayPresence value={project}>
      {(activeProject) => (
        <GitlabProjectDecisionDrawerInner
          key={`${activeProject.projectId}:${activeProject.decision}:${activeProject.productionBranch ?? ""}`}
          project={activeProject}
          busy={busy}
          error={error}
          onSave={onSave}
          onClose={onClose}
        />
      )}
    </OverlayPresence>
  );
}
