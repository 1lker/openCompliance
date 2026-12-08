import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Selector } from "@astryxdesign/core/Selector";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listRisks } from "../risk-register/transport";
import { type ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { Actions, TightStack } from "../ui/layout";

export type RiskChoice = { id: string; title: string };

const NO_RISK = "";

/** An optional risk the exception accepts, chosen by title from the risk register, page by page. */
export default function RiskPicker({ access, value, disabled, onChange, onAccessError }: {
  access: WorkspaceAccess;
  value?: RiskChoice;
  disabled: boolean;
  onChange: (risk?: RiskChoice) => void;
  onAccessError: (error?: ApiError) => void;
}) {
  const [risks, setRisks] = useState<RiskChoice[]>([]);
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");
  const lifetime = useRef<AbortController | null>(null);

  const load = useCallback(async (before: string | null) => {
    lifetime.current?.abort();
    const controller = new AbortController();
    lifetime.current = controller;
    setStatus("loading");
    try {
      const page = await listRisks(access, before, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      const loaded = page.items.map(({ id, title }) => ({ id, title }));
      setRisks((current) => (before === null ? loaded : [...current, ...loaded.filter((risk) => !current.some((item) => item.id === risk.id))]));
      setNextBefore(page.nextBefore);
      setStatus("ready");
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessError(failure);
        return;
      }
      setStatus("error");
    }
  }, [access, onAccessError]);

  useEffect(() => {
    void load(null);
    return () => lifetime.current?.abort();
  }, [load]);

  const options = [{ value: NO_RISK, label: "No risk" }, ...risks.map((risk) => ({ value: risk.id, label: risk.title }))];
  return (
    <TightStack>
      <Selector label="Accepted risk" description="The risk from the risk register this exception accepts."
        options={options} value={value?.id ?? NO_RISK} isDisabled={disabled || status === "loading"}
        isOptional onChange={(id) => onChange(risks.find((risk) => risk.id === id))} />
      {status === "error" && (
        <Banner status="error" role="alert" title="Could not load risks."
          endContent={<Button type="button" label="Retry" variant="secondary" onClick={() => void load(null)} />} />
      )}
      {status === "ready" && nextBefore !== null && (
        <Actions>
          <Button type="button" label="Load more risks" variant="ghost" isDisabled={disabled}
            onClick={() => void load(nextBefore)} />
        </Actions>
      )}
    </TightStack>
  );
}
