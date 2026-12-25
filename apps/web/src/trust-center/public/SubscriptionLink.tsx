import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "../../shared/apiError";
import { useActionToast } from "../../ui/feedback";
import { TightStack } from "../../ui/layout";
import { ConfirmDialog, InfoDialog } from "../../ui/overlay/Dialogs";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { WrittenText } from "../../ui/WrittenText";
import { codeFromFragment } from "../../workspace-session/signInLink";
import { loadUnconfirmedRequest, postVisitorRequest } from "./transport";

/** What each link of our emails does, by the name its token has in the address. */
const ENDPOINTS = {
  confirm: "subscriptions/confirm",
  unsubscribe: "subscriptions/unsubscribe",
  request: "access-requests/confirm",
} as const;
type LinkAction = keyof typeof ENDPOINTS;
const ACTIONS: readonly LinkAction[] = ["confirm", "unsubscribe", "request"];

type LinkIntent = { action: LinkAction; token: string | undefined };

/**
 * Opens a link from a Trust Center email: a subscription to confirm or end, or a document request to confirm.
 * Strip the private fragment even when the Trust Center is hidden. Following a link alone never changes anything.
 */
export function SubscriptionLink({ slug }: { slug: string }) {
  const [intent, setIntent] = useState<LinkIntent | null>(null);
  useEffect(() => {
    function readLink() {
      const { hash, pathname, search } = window.location;
      const params = new URLSearchParams(hash.slice(1));
      const action = ACTIONS.find((name) => params.has(name));
      if (!action) return;
      const token = codeFromFragment(hash, action);
      window.history.replaceState(window.history.state, "", pathname + search);
      setIntent({ action, token });
    }
    readLink();
    window.addEventListener("hashchange", readLink);
    return () => window.removeEventListener("hashchange", readLink);
  }, []);

  return (
    <OverlayPresence value={intent}>
      {(link) => <LinkDecision slug={slug} link={link} onClose={() => setIntent(null)} />}
    </OverlayPresence>
  );
}

function LinkDecision({ slug, link, onClose }: {
  slug: string;
  link: LinkIntent;
  onClose: () => void;
}) {
  const { t } = useTranslation("trust-visitor");
  const { t: tc } = useTranslation("trust-center");
  const toast = useActionToast();
  const { action, token } = link;
  const change = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: () => postVisitorRequest(slug, ENDPOINTS[action], { token: token ?? "" }),
    onSuccess: () => {
      onClose();
      toast.done(t(`${action}.done`));
    },
  });
  // Everything the team will read under this address, also what someone else may have typed.
  const request = useQuery({
    queryKey: ["trust-center-unconfirmed-request", slug, token],
    queryFn: () => loadUnconfirmedRequest(slug, token ?? ""),
    enabled: action === "request" && Boolean(token),
    gcTime: 0,
    staleTime: Infinity,
  });
  const asked = request.data && [
    { label: t("email"), value: <bdi>{request.data.email}</bdi> },
    { label: tc("fullName"), value: <bdi>{request.data.name}</bdi> },
    { label: tc("visitor.company"), value: <bdi>{request.data.organisation}</bdi> },
    { label: t("request.purpose"), value: request.data.purpose && <WrittenText>{request.data.purpose}</WrittenText> },
    { label: tc("tabs.documents"), value: <TightStack>{request.data.documents.map((title, index) => <Text key={index}><bdi>{title}</bdi></Text>)}</TightStack> },
  ];
  const error = change.error ?? request.error;
  const status = error instanceof ApiError ? error.status : null;
  if (!token || status === 400 || status === 404) {
    return (
      <InfoDialog title={t("invalidLink")} closeLabel={t("close")} onClose={onClose}>
        <Text>{t(`${action}.invalid`)}</Text>
      </InfoDialog>
    );
  }
  return (
    <ConfirmDialog
      title={t(`${action}.title`)}
      description={request.data ? t("request.asked") : t(`${action}.description`)}
      facts={asked}
      isChecking={request.isFetching}
      actionLabel={request.isError ? t("shell-home:shell.retry") : t(`${action}.submit`)}
      actionVariant="primary"
      cancelLabel={t("cancel")}
      onClose={onClose}
      isBusy={change.isPending}
      onConfirm={() => { if (request.isError) void request.refetch(); else change.mutate(); }}
      error={error && !request.isFetching ? t(status === 429 ? "rateLimited" : action === "request" ? "request.failure" : "linkFailure") : undefined}
    />
  );
}
