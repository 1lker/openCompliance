import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { useRef, useState } from "react";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { verificationFailureMessage, verifyConnection, type VerificationScope } from "./verification";

/** Asks GitHub whether the installation answers. It says so while it waits. A yes is a toast and the page's own health; a no is a notice on the page. */
export function useConnectionVerification({ scope, signal, onAccessFailure, onHealthChanged }: {
  scope: VerificationScope;
  signal: AbortSignal;
  onAccessFailure: (failure: unknown) => boolean;
  onHealthChanged: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [failure, setFailure] = useState("");
  const [checking, setChecking] = useState(false);
  const toast = useActionToast();
  const pending = useRef(false);

  async function verify() {
    if (pending.current || signal.aborted) return;
    pending.current = true;
    setChecking(true);
    setFailure("");
    const hideProgress = toast.lasting("github-verify", t("providers.github.verifyingConnection"));
    try {
      await verifyConnection(scope, withRequestTimeout(signal, VERIFICATION_TIMEOUT_MS));
      if (signal.aborted) return;
      toast.done(t("providers.github.connectionVerified"));
      onHealthChanged();
    } catch (error) {
      if (signal.aborted || onAccessFailure(error)) return;
      setFailure(verificationFailureMessage(error));
      onHealthChanged();
    } finally {
      hideProgress();
      pending.current = false;
      if (!signal.aborted) setChecking(false);
    }
  }

  const notice = failure ? (
    <Banner status="warning" role="alert" title={t("providers.github.githubConnectionCouldNotBeVerified")} description={failure} />
  ) : undefined;
  return { verify, checking, notice };
}
