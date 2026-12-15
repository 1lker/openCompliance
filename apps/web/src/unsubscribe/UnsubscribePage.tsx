import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, type ReactNode } from "react";
import { categoryText } from "../notifications/NotificationChoices";
import { notificationCategories, type NotificationCategory } from "../notifications/choicesTransport";
import { viewPaths } from "../routes/paths";
import { isRecord } from "../shared/decoders";
import { Actions, PageFailure, SignInFrame } from "../ui/layout";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";

/** What an unsubscribe link turns off: one kind of event's email for one member. */
type LinkState = { category: NotificationCategory; off: boolean };

class LinkInvalidError extends Error {}

function decode(payload: unknown): LinkState {
  if (!isRecord(payload) || typeof payload.off !== "boolean"
    || !(notificationCategories as readonly unknown[]).includes(payload.category)) {
    throw new Error("Invalid unsubscribe answer");
  }
  return { category: payload.category as NotificationCategory, off: payload.off };
}

async function call(token: string, method: "GET" | "POST", signal?: AbortSignal): Promise<LinkState> {
  const response = await fetch(`/api/notifications/unsubscribe?token=${encodeURIComponent(token)}`, {
    method,
    cache: "no-store",
    signal,
  });
  if (response.status === 404 || response.status === 400) throw new LinkInvalidError();
  if (!response.ok) throw new Error(`Unsubscribe failed (${response.status})`);
  return decode(await response.json());
}

function settingsLink(): ReactNode {
  return <Link href={viewPaths.notifications}>notification settings</Link>;
}

/**
 * The page an email's "Turn off these emails" link opens, without signing in. Opening it changes nothing (mail
 * scanners follow links); the button turns that kind of email off.
 */
export function UnsubscribePage({ token, appearanceMenu }: { token: string; appearanceMenu?: ReactNode }) {
  useEffect(() => {
    document.title = "Turn off emails";
  }, []);
  const link = useQuery({
    queryKey: ["unsubscribe", token],
    queryFn: ({ signal }) => call(token, "GET", signal),
    enabled: token !== "",
    retry: (count, error) => !(error instanceof LinkInvalidError) && count < 2,
  });
  const confirm = useMutation({ mutationFn: () => call(token, "POST") });

  let body: ReactNode;
  if (token === "" || link.error instanceof LinkInvalidError || confirm.error instanceof LinkInvalidError) {
    body = (
      <Text as="p">
        This link no longer works. Sign in and choose which emails you get in {settingsLink()}.
      </Text>
    );
  } else if (link.status === "pending") {
    body = <DividerRowsSkeleton rows={2} label="Checking the link" />;
  } else if (link.status === "error") {
    body = <PageFailure kind="load" title="Could not check this link" onRetry={() => { void link.refetch(); }} />;
  } else {
    const label = categoryText[link.data.category].label;
    const off = confirm.data?.off ?? link.data.off;
    body = off ? (
      <Text as="p" role="status">
        You no longer get emails for “{label}”. Change this any time in {settingsLink()}.
      </Text>
    ) : (
      <>
        <Text as="p">
          Stop emails for “{label}”? Your other emails and your inbox in the app stay as they are.
        </Text>
        {confirm.isError && (
          <PageFailure kind="load" title="Could not turn these emails off" onRetry={() => confirm.mutate()} />
        )}
        <Actions>
          <Button
            label="Turn off these emails"
            variant="primary"
            isLoading={confirm.isPending}
            onClick={() => confirm.mutate()}
          />
        </Actions>
      </>
    );
  }

  return (
    <SignInFrame appearanceMenu={appearanceMenu}>
      <Heading level={1}>Turn off emails</Heading>
      {body}
    </SignInFrame>
  );
}
