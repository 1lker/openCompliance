import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { Page, PageFailure } from "../ui/layout";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { WrittenText } from "../ui/WrittenText";

type Proof = components["schemas"]["LinkProof"];
type PublicPolicy = components["schemas"]["PublicPolicy"];

// Neither the proof nor the name belongs in a query key, a URL sent to the server or a session.
async function submit(action: "read" | "accept", body: Proof | components["schemas"]["LinkAcceptance"], signal?: AbortSignal) {
  return fetch(`/api/public/policy-acknowledgements/${action}`, {
    method: "POST", credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: withRequestTimeout(signal),
  });
}

export default function PublicAcknowledgement({ proof }: { proof: Proof }) {
  const { t } = useTranslation("policies-risks-checks");
  const [name, setName] = useState("");
  const policy = useQuery({
    queryKey: ["public-policy"],
    retry: false,
    staleTime: Infinity,
    gcTime: 0,
    queryFn: async ({ signal }): Promise<PublicPolicy> => {
      const response = await submit("read", proof, signal);
      if (!response.ok) throw new Error(String(response.status));
      return response.json();
    },
  });
  const accept = useMutation({
    mutationFn: async () => {
      const response = await submit("accept", { proof, typedName: name.trim() });
      if (!response.ok) throw new Error(String(response.status));
    },
  });
  if (accept.isSuccess) return <Page type="form" contentRole="main" title={t("ack.acceptedByLink")} />;
  if (policy.isPending) return <PageSkeleton kind="form" label={t("ack.loadingAssigned")} />;
  if (policy.error?.message === "404" || accept.error?.message === "404") {
    return <Page type="form" contentRole="main" title={t("ack.linkUnavailable")} />;
  }
  if (!policy.data) return (
    <Page type="form" contentRole="main">
      <PageFailure kind="load" title={t("ack.readAssignedFailed")} onRetry={() => void policy.refetch()} />
    </Page>
  );
  const invalid = accept.error?.message === "400" || Array.from(name.trim()).length > TITLE_MAX;
  return (
    <Page type="form" contentRole="main" title={policy.data.title}>
      <WrittenText as="p" dir="auto">{policy.data.content}</WrittenText>
      <FormLayout>
        {accept.isError && !invalid && <Banner status="error" role="alert" title={t("ack.linkFailed")} />}
        <TextInput label={t("ack.typedName")} value={name} isDisabled={accept.isPending}
          status={invalid ? { type: "error", message: t("ack.invalidName") } : undefined}
          onChange={(value) => { setName(value); if (accept.isError) accept.reset(); }}
        />
        <Button variant="primary" label={t("ack.acceptLink")} isLoading={accept.isPending}
          isDisabled={!name.trim() || invalid || accept.isPending} onClick={() => accept.mutate()} />
      </FormLayout>
    </Page>
  );
}
