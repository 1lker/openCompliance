import { connectorCount, connectorText } from "../connectors/connectorText";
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
import { FormSection } from "../ui/forms/FormSection";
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
  const { t } = useTranslation("evidence-connectors");
  const groups = new Set(projects.map((project) => projectGroupPath(project.pathWithNamespace)));
  const selectedCount = projects.filter((project) => project.decision === "selected").length;
  const outOfScopeCount = projects.filter((project) => project.decision === "out_of_scope").length;
  const undecidedCount = projects.length - selectedCount - outOfScopeCount;

  const meta = projects.length > 0
    ? t("providers.gitlab.selectedGroups", { count: groups.size, amount: connectorCount(groups.size), selected: connectorCount(selectedCount), total: connectorCount(projects.length) })
    : undefined;

  const rowMenu = (project: GitlabProjectRecord) => {
    const decided = normalizeProjectDecision(project.decision) !== "undecided";
    return (
      <MoreMenu
        label={t("providers.common.actionsFor", { v0: project.pathWithNamespace })}
        alignment="end"
        isDisabled={busy}
        items={[{
          label: decided ? t("providers.common.changeDecision") : t("providers.gitlab.decideProject"),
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
            t("providers.gitlab.group", { v0: group }),
            !project.accessible && t("providers.gitlab.notReachableByCurrentToken"),
            project.decidedAt && <>{t("providers.gitlab.decided")} <DateText value={project.decidedAt} /></>,
          ]}
        />
      </TightStack>
    );
  };

  const branchCell = (project: GitlabProjectRecord) => {
    const branch = branchLabel(project);
    return (
      <TightStack>
        {branch.name ? <MachineText>{branch.name}</MachineText> : <Text color="secondary">{t("providers.common.notSet")}</Text>}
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
    header: t("providers.common.actions"),
    width: pixel(96),
    align: "end",
    renderCell: (project) => <Actions align="end">{rowMenu(project)}</Actions>,
  };

  const narrowColumns: TableColumn<GitlabProjectRecord>[] = [
    {
      key: "project",
      header: t("providers.common.project"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (project) => {
        const branch = branchLabel(project);
        return (
          <TightStack>
            <MachineText>{project.pathWithNamespace}</MachineText>
            <InlineFacts
              items={[
                t("providers.gitlab.group", { v0: projectGroupPath(project.pathWithNamespace) }),
                branch.name ? t("providers.gitlab.branch3", { v0: branch.name }) : t("providers.common.noProductionBranch"),
                !project.accessible && t("providers.gitlab.notReachable"),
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
    { key: "project", header: t("providers.common.project"), width: proportional(1.8, { minWidth: 0 }), renderCell: projectCell },
    { key: "branch", header: t("providers.common.productionBranch"), width: proportional(1.2, { minWidth: 0 }), renderCell: branchCell },
    { key: "scope", header: t("providers.gitlab.scope"), width: proportional(1.2, { minWidth: 0 }), renderCell: scopeCell },
    ...(canDecide ? [actionsColumn] : []),
  ];

  return (
    <Region
      title={t("providers.gitlab.groupsAndProjects")}
      meta={meta}
      description={t("providers.gitlab.chooseWhichDiscoveredGitLabProjectsAreInScope")}
    >
      {projects.length === 0 ? (
        <EmptyState
          variant="first-use"
          placement="region"
          hint={connected
            ? t("providers.gitlab.verifyTheGitLabConnectionFromTheConnectionMenu")
            : t("providers.gitlab.connectGitLabToDiscoverGroupsAndProjectsVisible")}
        >
          {t("providers.gitlab.noProjectsDiscoveredYet")}
        </EmptyState>
      ) : (
        <>
          <Facts placement="page" aria-label={t("providers.gitlab.projectScopeSummary")}>
            <MetadataListItem label={t("providers.gitlab.groups")}>{groups.size}</MetadataListItem>
            <MetadataListItem label={t("providers.gitlab.selected2")}>{selectedCount}</MetadataListItem>
            <MetadataListItem label={t("providers.common.outOfScope")}>{outOfScopeCount}</MetadataListItem>
            <MetadataListItem label={t("providers.common.notDecided")}>{undecidedCount}</MetadataListItem>
          </Facts>
          <RegisterTable
            kind="records"
            aria-label={t("providers.gitlab.gitlabProjects")}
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
  const { t } = useTranslation("evidence-connectors");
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
    ? t("providers.gitlab.chooseWhetherThisProjectIsSelectedOrOut")
    : decision === "out_of_scope" && reasonLength === 0
      ? t("providers.gitlab.enterAReasonForMarkingThisProjectOut")
      : decision === "out_of_scope" && reasonLength > TEXT_MAX
        ? t("providers.gitlab.useCharactersOrFewer", { v0: formatNumber(TEXT_MAX) })
        : undefined;

  const isDirty = decision !== initialChoice
    || (decision === "selected" && trimmedBranch !== initialBranch.trim())
    || (decision === "out_of_scope" && trimmedReason !== initialReason.trim());

  const submitLabel = decision === "selected"
    ? t("providers.gitlab.selectProject")
    : decision === "out_of_scope"
      ? t("providers.common.markOutOfScope")
      : t("providers.common.saveDecision");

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
      title={t("providers.gitlab.decideGitLabProject")}
      subtitle={project.pathWithNamespace}
      size="wide"
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={disabledReason}
      error={error || undefined}
      onSubmit={handleSubmit}
      onClose={onClose}
    >
      <FormSection title={t("providers.common.project")}>
      <Facts placement="stack">
        <MetadataListItem label={t("providers.common.project")}>
          <MachineText>{project.pathWithNamespace}</MachineText>
        </MetadataListItem>
        <MetadataListItem label={t("providers.gitlab.group2")}>
          <MachineText>{projectGroupPath(project.pathWithNamespace)}</MachineText>
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.defaultBranch")}>
          {project.defaultBranch ? <MachineText>{project.defaultBranch}</MachineText> : t("providers.common.notReported")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.lastSeen")}>
          <DateText value={project.lastSeenAt} withTime />
        </MetadataListItem>
      </Facts>

      </FormSection>
      <FormSection title={t("providers.common.decision")} description={t("providers.gitlab.verifiesLiveTokenReachabilityAndSavesYourDecision", { v0: project.pathWithNamespace })}>
      <RadioList
        label={t("providers.common.decision")}
        value={decision}
        isDisabled={busy}
        onChange={(value) => setDecision(value as DecisionChoice)}
      >
        <RadioListItem
          value="selected"
          label={t("providers.gitlab.selectThisProject")}
          description={t("providers.gitlab.collectMergeRequestApprovalAndBranchRuleEvidence")}
        />
        <RadioListItem
          value="out_of_scope"
          label={t("providers.common.markOutOfScope")}
          description={t("providers.gitlab.skipThisProjectDuringCollectionAndRecordThe")}
        />
      </RadioList>

      {decision === "selected" && (
        <TextInput
          label={t("providers.common.productionBranch")}
          isOptional
          placeholder={project.defaultBranch ?? "main"}
          labelTooltip={t("providers.gitlab.leaveEmptyToUseGitLabSDefaultBranch")}
          value={productionBranch}
          onChange={setProductionBranch}
          isDisabled={busy}
        />
      )}

      {decision === "out_of_scope" && (
        <TextArea
          label={t("providers.gitlab.outOfScopeReason")}
          labelTooltip={t("providers.common.upToCharacters", { v0: formatNumber(TEXT_MAX) })}
          value={reason}
          onChange={setReason}
          rows={3}
          maxLength={TEXT_MAX}
          isDisabled={busy}
          status={submitted && disabledReason ? { type: "error", message: disabledReason } : undefined}
        />
      )}
      </FormSection>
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
