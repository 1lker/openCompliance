import { InternationalizationProvider } from "@astryxdesign/core/i18n";
import trTR from "@astryxdesign/core/locales/tr-TR.generated.js";
import { useTranslation } from "react-i18next";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import FrameworkPacks from "../../framework-packs/FrameworkPacks";
import ImportPackDrawer from "../../framework-packs/ImportPackDrawer";
import { packSearch } from "../../framework-packs/pack-display";
import { ADD_STARTER_CONTROLS_BUTTON_ID, frameworkActionOpener } from "../../framework-packs/PackImportAction";
import { packKeys } from "../../framework-packs/queries";
import { packKey, type PackSummary } from "../../framework-packs/transport";
import { isScopeFailure } from "../../framework-packs/useFrameworkPacks";
import IsmsApprovals from "../../iso27001-isms/IsmsApprovals";
import { ApiError } from "../../shared/apiError";
import StarterControlsDrawer from "../../starter-controls/StarterControlsDrawer";
import { useStarterFlow } from "../../starter-controls/useStarterFlow";
import { focusAfterClosingModals, OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { reachesSection } from "../../workspace-session/capabilities";
import { useShellActions, useWorkspaceRoute } from "../workspaceRouteContext";
import OverviewFallback from "./OverviewFallback";

const messages = { tr: trTR };

export default function FrameworksScreen() {
  const { i18n } = useTranslation("controls-frameworks");
  return (
    <InternationalizationProvider locale={i18n.language} messages={messages}>
      <FrameworksScreenContent />
    </InternationalizationProvider>
  );
}

function FrameworksScreenContent() {
  const queryClient = useQueryClient();
  const { access, sessionKey, search, verifyingNavigation, overview, onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const { packImportRequested, onPackImportHandled, starterRequested, onStarterHandled } = useShellActions();
  const isOperator = access?.role === "operator";
  const managesFrameworks = isOperator && reachesSection(access, "frameworkCounts");
  const hasPack = new URLSearchParams(search).has("pack");
  const [packImportOpen, setPackImportOpen] = useState(false);
  const starterOpenedFromHeader = useRef(false);
  const pendingFocus = useRef<"import" | "starter" | undefined>(undefined);
  const handleStarterRequest = useCallback(() => {
    onStarterHandled();
    setPackImportOpen(false);
    starterOpenedFromHeader.current = true;
  }, [onStarterHandled]);
  const starter = useStarterFlow({
    isEnabled: managesFrameworks,
    search,
    isVerifying: verifyingNavigation,
    requested: starterRequested,
    onRequestHandled: handleStarterRequest,
    onNavigateSearch,
  });
  const { close: closeStarter } = starter;
  /** Counts the times the flow added controls, so the requirement view reads its counts again instead of showing what it had. */
  const [additions, setAdditions] = useState(0);

  useEffect(() => {
    if (!packImportRequested || verifyingNavigation) return;
    onPackImportHandled();
    if (isOperator && !hasPack) {
      closeStarter();
      starterOpenedFromHeader.current = false;
      setPackImportOpen(true);
    }
  }, [packImportRequested, verifyingNavigation, onPackImportHandled, isOperator, hasPack, closeStarter]);

  const prevSessionKey = useRef(sessionKey);
  useEffect(() => {
    if (prevSessionKey.current === sessionKey) return;
    prevSessionKey.current = sessionKey;
    setPackImportOpen(false);
    closeStarter();
    starterOpenedFromHeader.current = false;
  }, [sessionKey, closeStarter]);

  useEffect(() => {
    if (hasPack) setPackImportOpen(false);
  }, [hasPack]);

  useLayoutEffect(() => {
    if (pendingFocus.current === "import" && !packImportOpen) {
      pendingFocus.current = undefined;
      return focusAfterClosingModals(() => frameworkActionOpener());
    }
    if (pendingFocus.current === "starter" && starter.openOn === undefined) {
      pendingFocus.current = undefined;
      return focusAfterClosingModals(() => frameworkActionOpener(ADD_STARTER_CONTROLS_BUTTON_ID));
    }
  }, [packImportOpen, starter.openOn]);

  const onScopeFailure = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    return true;
  }, [onAccessChange]);

  if (!isOperator) return <OverviewFallback overview={overview} />;
  if (!managesFrameworks) {
    return verifyingNavigation ? <WorkspacePending view="frameworks" /> : (
      <IsmsApprovals key={sessionKey} access={access} search={search} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    );
  }
  return verifyingNavigation ? (
    <WorkspacePending view="frameworks" />
  ) : (
    <>
      <FrameworkPacks key={sessionKey} access={access} search={search} additions={additions} onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange} onAddStarter={starter.open} />
      <OverlayPresence key={`import-${sessionKey}`} value={packImportOpen}>
        <ImportPackDrawer access={access} isOpen
          onClose={() => {
            pendingFocus.current = "import";
            setPackImportOpen(false);
          }}
          onImported={(pack) => {
            queryClient.setQueryData<PackSummary[]>(packKeys.list(access), (current) => {
              if (!current) return undefined;
              const importedKey = packKey(pack);
              const index = current.findIndex((candidate) => packKey(candidate) === importedKey);
              if (index < 0) return [...current, pack];
              const next = [...current];
              next[index] = pack;
              return next;
            });
            void queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true });
            setPackImportOpen(false);
            onNavigateSearch(packSearch(pack));
          }}
          onScopeFailure={onScopeFailure} />
      </OverlayPresence>
      <OverlayPresence key={`starter-${sessionKey}`} value={starter.openOn ?? null}>
        {(openOn) => (
          <StarterControlsDrawer access={access} search={search} openOn={openOn}
            onClose={({ created }) => {
              if (starterOpenedFromHeader.current) {
                starterOpenedFromHeader.current = false;
                pendingFocus.current = "starter";
              }
              starter.close();
              if (created) setAdditions((count) => count + 1);
            }}
            onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
        )}
      </OverlayPresence>
    </>
  );
}
