import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { components } from "../generated/schema";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { PublicTrustCenterShell } from "../trust-center/public/PublicTrustCenterShell";
import { ContentStack, PageFailure } from "../ui/layout";
import { PublicDocument } from "../ui/layout/StandalonePage";
import { PageHeader } from "../ui/PageHeader";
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

function useLogo(png?: string | null) {
  const [url, setUrl] = useState<string>();
  useEffect(() => {
    if (!png) return;
    const bytes = Uint8Array.from(atob(png), (char) => char.charCodeAt(0));
    const src = URL.createObjectURL(new Blob([bytes], { type: "image/png" }));
    setUrl(src);
    return () => URL.revokeObjectURL(src);
  }, [png]);
  return png ? url : undefined;
}

export default function PublicAcknowledgement({ proof }: { proof: Proof }) {
  const { t } = useTranslation("policies-risks-checks");
  const [name, setName] = useState("");
  const [submitted, setSubmitted] = useState(false);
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
  const icon = useLogo(policy.data?.workspaceLogo);
  const refused = policy.error?.message === "404" || accept.error?.message === "404";
  const invalid = accept.error?.message === "400" || !name.trim() || Array.from(name.trim()).length > TITLE_MAX;
  const brand = {
    name: (!refused && policy.data?.workspaceName) || t("shell-home:nav.openCompliance"),
    icon: refused ? undefined : icon,
  };
  return (
    <PublicTrustCenterShell documentBrand={brand}>
      {policy.isPending ? <PageSkeleton kind="form" label={t("ack.loadingAssigned")} />
        : refused || accept.isSuccess ? (
          <ContentStack>
            <Icon icon={refused ? "oc:locked" : "check"} />
            <PageHeader title={t(refused ? "ack.linkUnavailable" : "ack.acceptedByLink")} />
            <Text color="secondary" role="status">{t(refused ? "ack.askForLink" : "ack.closePage")}</Text>
          </ContentStack>
        ) : !policy.data ? (
          <PageFailure kind="load" title={t("ack.readAssignedFailed")} onRetry={() => void policy.refetch()} />
        ) : (
          <PublicDocument
            onSubmit={() => {
              setSubmitted(true);
              if (!invalid && !accept.isPending) accept.mutate();
            }}
            field={(
              <TextInput label={t("ack.typedName")} value={name} isDisabled={accept.isPending}
                status={submitted && invalid ? { type: "error", message: t("ack.invalidName") } : undefined}
                onChange={(value) => { setName(value); if (accept.isError) accept.reset(); }}
              />
            )}
            action={<Button type="submit" variant="primary" label={t("ack.acceptLink")} isLoading={accept.isPending} isDisabled={accept.isPending} />}
          >
            <PageHeader title={policy.data.title} />
            <ContentStack>
              {policy.data.content.split(/\r?\n/).map((line, index) => (
                <WrittenText key={index} as="p" dir="auto">{line}</WrittenText>
              ))}
            </ContentStack>
            {accept.isError && !invalid && <Banner status="error" role="alert" title={t("ack.linkFailed")} />}
          </PublicDocument>
        )}
    </PublicTrustCenterShell>
  );
}
