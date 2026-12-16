import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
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
import { Actions, EmptyState, Facts, InlineFacts, MachineText, Region, RegisterTable, TightStack } from "../ui/layout";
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
    return { name: override, note: fallback ? connectorText("providers.gitlab.overrideDefault", { v0: fallback }) : connectorText("providers.gitlab.productionBranchOverride") };
  }
  if (override) return { name: override, note: connectorText("providers.common.defaultBranch") };
  if (fallback) return { name: fallback, note: connectorText("providers.common.defaultBranch") };
  return { name: null, note: connectorText("providers.gitlab.unsetOnGitLab") };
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const groups = new Set(projects.map((project) => projectGroupPath(project.pathWithNamespace)));
  const selectedCount = projects.filter((project) => project.decision === "selected").length;
  const outOfScopeCount = projects.filter((project) => project.decision === "out_of_scope").length;
  const undecidedCount = projects.length - selectedCount - outOfScopeCount;

  const meta = projects.length > 0
    ? tProvider("providers.gitlab.selectedGroups", { count: groups.size, amount: formatCount(groups.size), selected: formatCount(selectedCount), total: formatCount(projects.length) })
    : undefined;

  const rowMenu = (project: GitlabProjectRecord) => {
    const decided = normalizeProjectDecision(project.decision) !== "undecided";
    return (
      <MoreMenu
        label={tProvider("providers.common.actionsFor", { v0: project.pathWithNamespace })}
        alignment="end"
        isDisabled={busy}
        items={[{
          label: decided ? tProvider("providers.common.changeDecision") : tProvider("providers.gitlab.decideProject"),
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
            tProvider("providers.gitlab.group", { v0: group }),
            !project.accessible && tProvider("providers.gitlab.notReachableByCurrentToken"),
            project.decidedAt && <>{tProvider("providers.gitlab.decided")} <DateText value={project.decidedAt} /></>,
          ]}
        />
      </TightStack>
    );
  };

  const branchCell = (project: GitlabProjectRecord) => {
    const branch = branchLabel(project);
    return (
      <TightStack>
        {branch.name ? <MachineText>{branch.name}</MachineText> : <Text color="secondary">{tProvider("providers.common.notSet")}</Text>}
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
    header: tProvider("providers.common.actions"),
    width: pixel(96),
    align: "end",
    renderCell: (project) => <Actions align="end">{rowMenu(project)}</Actions>,
  };

  const narrowColumns: TableColumn<GitlabProjectRecord>[] = [
    {
      key: "project",
      header: tProvider("providers.common.project"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (project) => {
        const branch = branchLabel(project);
        return (
          <TightStack>
            <MachineText>{project.pathWithNamespace}</MachineText>
            <InlineFacts
              items={[
                tProvider("providers.gitlab.group", { v0: projectGroupPath(project.pathWithNamespace) }),
                branch.name ? tProvider("providers.gitlab.branch3", { v0: branch.name }) : tProvider("providers.common.noProductionBranch"),
                !project.accessible && tProvider("providers.gitlab.notReachable"),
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
    { key: "project", header: tProvider("providers.common.project"), width: proportional(1.8, { minWidth: 0 }), renderCell: projectCell },
    { key: "branch", header: tProvider("providers.common.productionBranch"), width: proportional(1.2, { minWidth: 0 }), renderCell: branchCell },
    { key: "scope", header: tProvider("providers.gitlab.scope"), width: proportional(1.2, { minWidth: 0 }), renderCell: scopeCell },
    ...(canDecide ? [actionsColumn] : []),
  ];

  return (
    <Region
      title={tProvider("providers.gitlab.groupsAndProjects")}
      meta={meta}
      description={tProvider("providers.gitlab.chooseWhichDiscoveredGitLabProjectsAreInScope")}
    >
      {projects.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={connected
            ? tProvider("providers.gitlab.verifyTheGitLabConnectionFromTheConnectionMenu")
            : tProvider("providers.gitlab.connectGitLabToDiscoverGroupsAndProjectsVisible")}
        >
          {tProvider("providers.gitlab.noProjectsDiscoveredYet")}
        </EmptyState>
      ) : (
        <>
          <Facts placement="page" aria-label={tProvider("providers.gitlab.projectScopeSummary")}>
            <MetadataListItem label={tProvider("providers.gitlab.groups")}>{groups.size}</MetadataListItem>
            <MetadataListItem label={tProvider("providers.gitlab.selected2")}>{selectedCount}</MetadataListItem>
            <MetadataListItem label={tProvider("providers.common.outOfScope")}>{outOfScopeCount}</MetadataListItem>
            <MetadataListItem label={tProvider("providers.common.notDecided")}>{undecidedCount}</MetadataListItem>
          </Facts>
          <RegisterTable
            kind="records"
            aria-label={tProvider("providers.gitlab.gitlabProjects")}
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
  const { t: tProvider } = useTranslation("evidence-connectors");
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
    ? tProvider("providers.gitlab.chooseWhetherThisProjectIsSelectedOrOut")
    : decision === "out_of_scope" && reasonLength === 0
      ? tProvider("providers.gitlab.enterAReasonForMarkingThisProjectOut")
      : decision === "out_of_scope" && reasonLength > TEXT_MAX
        ? tProvider("providers.gitlab.useCharactersOrFewer", { v0: formatNumber(TEXT_MAX) })
        : undefined;

  const isDirty = decision !== initialChoice
    || (decision === "selected" && trimmedBranch !== initialBranch.trim())
    || (decision === "out_of_scope" && trimmedReason !== initialReason.trim());

  const submitLabel = decision === "selected"
    ? tProvider("providers.gitlab.selectProject")
    : decision === "out_of_scope"
      ? tProvider("providers.common.markOutOfScope")
      : tProvider("providers.common.saveDecision");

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
      title={tProvider("providers.gitlab.decideGitLabProject")}
      subtitle={tProvider("providers.gitlab.verifiesLiveTokenReachabilityAndSavesYourDecision", { v0: project.pathWithNamespace })}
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
        <MetadataListItem label={tProvider("providers.common.project")}>
          <MachineText>{project.pathWithNamespace}</MachineText>
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.gitlab.group2")}>
          <MachineText>{projectGroupPath(project.pathWithNamespace)}</MachineText>
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.defaultBranch")}>
          {project.defaultBranch ? <MachineText>{project.defaultBranch}</MachineText> : tProvider("providers.common.notReported")}
        </MetadataListItem>
        <MetadataListItem label={tProvider("providers.common.lastSeen")}>
          <DateText value={project.lastSeenAt} withTime />
        </MetadataListItem>
      </Facts>

      <RadioList
        label={tProvider("providers.common.decision")}
        value={decision}
        isDisabled={busy}
        onChange={(value) => setDecision(value as DecisionChoice)}
      >
        <RadioListItem
          value="selected"
          label={tProvider("providers.gitlab.selectThisProject")}
          description={tProvider("providers.gitlab.collectMergeRequestApprovalAndBranchRuleEvidence")}
        />
        <RadioListItem
          value="out_of_scope"
          label={tProvider("providers.common.markOutOfScope")}
          description={tProvider("providers.gitlab.skipThisProjectDuringCollectionAndRecordThe")}
        />
      </RadioList>

      {decision === "selected" && (
        <TextInput
          label={tProvider("providers.common.productionBranch")}
          isOptional
          placeholder={project.defaultBranch ?? "main"}
          description={tProvider("providers.gitlab.leaveEmptyToUseGitLabSDefaultBranch")}
          value={productionBranch}
          onChange={setProductionBranch}
          isDisabled={busy}
        />
      )}

      {decision === "out_of_scope" && (
        <TextArea
          label={tProvider("providers.gitlab.outOfScopeReason")}
          description={tProvider("providers.common.upToCharacters", { v0: formatNumber(TEXT_MAX) })}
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
