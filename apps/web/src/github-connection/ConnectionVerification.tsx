import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useRef, useState } from "react";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { Facts, Region, TightStack } from "../ui/layout";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CheckTimestamp } from "../WorkspaceOverview";
import {
  collectionFailureMessage,
  verificationFailureMessage,
  verifyConnection,
  type VerificationResult,
  type VerificationScope,
} from "./verification";

type State =
  | { kind: "idle" | "checking" }
  | { kind: "ready"; result: VerificationResult }
  | { kind: "error"; message: string };

function RecordedCoverage({ coverage }: { coverage: VerificationResult["coverage"] }) {
  const { t } = useTranslation("evidence-connectors");
  const { checkpoint, lastWindow } = coverage;
  return (
    <Facts placement="page">
      <MetadataListItem label={t("providers.common.connection")}>
        <ConnectorHealthText state="verified" reason={t("providers.github.installationReachable")} />
      </MetadataListItem>
      <MetadataListItem label={t("providers.github.lastCompleteCheckpoint")}>
        {checkpoint ? <CheckTimestamp value={checkpoint} /> : t("providers.github.noCompleteCheckpointRecorded")}
      </MetadataListItem>
      <MetadataListItem label={t("providers.github.latestCollectionWindow")}>
        {lastWindow ? (
          <TightStack>
            <Text as="p" weight="semibold">{lastWindow.complete ? t("providers.github.complete") : t("providers.github.incomplete2")}</Text>
            <Text as="p">{t("providers.github.from")} <CheckTimestamp value={lastWindow.from} /> {t("providers.github.untilTime")} <CheckTimestamp value={lastWindow.until} /> {t("providers.github.exclusive")}</Text>
            <Text as="p" color="secondary">{t("providers.common.recorded")} <CheckTimestamp value={lastWindow.recordedAt} /></Text>
            {!lastWindow.complete && <Text as="p">{collectionFailureMessage(lastWindow.reason)}</Text>}
          </TightStack>
        ) : t("providers.github.noCollectionWindowHasBeenRecorded")}
      </MetadataListItem>
    </Facts>
  );
}

export default function ConnectionVerification({
  scope,
  signal,
  disconnected = false,
  onAccessFailure,
  onHealthChanged,
}: {
  scope: VerificationScope;
  signal: AbortSignal;
  disconnected?: boolean;
  onAccessFailure: (failure: unknown) => boolean;
  onHealthChanged?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [state, setState] = useState<State>({ kind: "idle" });
  const toast = useActionToast();
  const pending = useRef(false);

  async function verify() {
    if (disconnected || pending.current || signal.aborted) return;
    pending.current = true;
    setState({ kind: "checking" });
    try {
      const result = await verifyConnection(scope, withRequestTimeout(signal, VERIFICATION_TIMEOUT_MS));
      if (!signal.aborted) {
        setState({ kind: "ready", result });
        toast.done(t("providers.github.connectionVerified"));
        onHealthChanged?.();
      }
    } catch (failure) {
      if (!signal.aborted && !onAccessFailure(failure)) {
        setState({ kind: "error", message: verificationFailureMessage(failure) });
        onHealthChanged?.();
      }
    } finally {
      pending.current = false;
    }
  }

  return (
    <Region
      title={t("providers.github.connectionVerification")}
      description={t("providers.github.checkLiveGitHubAppReachabilityAndInspectThe")}
      actions={(
        <Button
          label={t("providers.common.verifyConnection")}
          variant="secondary"
          isLoading={state.kind === "checking"}
          isDisabled={disconnected}
          onClick={() => void verify()}
        />
      )}
    >
      {state.kind === "error" && (
        <Banner
          status="warning"
          role="alert"
          title={t("providers.github.githubConnectionCouldNotBeVerified")}
          description={state.message}
        />
      )}
      {state.kind === "ready" && (
        <RecordedCoverage coverage={state.result.coverage} />
      )}
    </Region>
  );
}
