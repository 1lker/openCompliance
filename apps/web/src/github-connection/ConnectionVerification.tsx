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
  const { checkpoint, lastWindow } = coverage;
  return (
    <Facts placement="page">
      <MetadataListItem label="Connection">
        <ConnectorHealthText state="verified" reason="Installation reachable" />
      </MetadataListItem>
      <MetadataListItem label="Last complete checkpoint">
        {checkpoint ? <CheckTimestamp value={checkpoint} /> : "No complete checkpoint recorded."}
      </MetadataListItem>
      <MetadataListItem label="Latest collection window">
        {lastWindow ? (
          <TightStack>
            <Text as="p" weight="semibold">{lastWindow.complete ? "Complete" : "Incomplete"}</Text>
            <Text as="p">From <CheckTimestamp value={lastWindow.from} /> until <CheckTimestamp value={lastWindow.until} /> (exclusive)</Text>
            <Text as="p" color="secondary">Recorded <CheckTimestamp value={lastWindow.recordedAt} /></Text>
            {!lastWindow.complete && <Text as="p">{collectionFailureMessage(lastWindow.reason)}</Text>}
          </TightStack>
        ) : "No collection window has been recorded."}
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
        toast.done("Connection verified.");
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
      title="Connection verification"
      description="Check live GitHub App reachability and inspect the latest recorded collection window."
      actions={(
        <Button
          label="Verify connection"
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
          title="GitHub connection could not be verified"
          description={state.message}
        />
      )}
      {state.kind === "ready" && (
        <RecordedCoverage coverage={state.result.coverage} />
      )}
    </Region>
  );
}
