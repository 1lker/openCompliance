import { Button } from "@astryxdesign/core/Button";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Actions, ContentStack, Notice, Region } from "../ui/layout";
import { signInErrorNotice, type SignInErrorNotice } from "../workspace-session/signInError";
import { signInWithProvider, type SignInProviderOption } from "./transport";

/**
 * Signs a member in through an identity provider their administrator connected in Settings: one button for each.
 * The browser leaves for the provider and comes back signed in, or to this page with the reason.
 */
export function ProviderSignIn({ headingLevel, providers, returnTo, secondary }: {
  headingLevel: 2 | 3;
  providers: SignInProviderOption[];
  /** Same-origin path to open after sign-in. */
  returnTo?: string;
  /** Another sign-in on the page holds the primary action. */
  secondary: boolean;
}) {
  const { t } = useTranslation();
  const [leaving, setLeaving] = useState<SignInProviderOption["kind"]>();
  const [error, setError] = useState<SignInErrorNotice | null>(null);
  // Coming back with the browser's Back button can show this page as it was left: mid-leave.
  useEffect(() => {
    const shown = (event: PageTransitionEvent) => {
      if (event.persisted) setLeaving(undefined);
    };
    window.addEventListener("pageshow", shown);
    return () => window.removeEventListener("pageshow", shown);
  }, []);
  const start = (kind: SignInProviderOption["kind"]) => {
    if (leaving) return;
    setLeaving(kind);
    setError(null);
    signInWithProvider(kind, returnTo).catch((failure: unknown) => {
      setLeaving(undefined);
      // Only a limit says something of its own; every other refusal ends the same way for the person.
      const notice = signInErrorNotice(failure);
      setError(notice.kind === "throttled" ? notice : { kind: "error", title: t("signIn.providerFailed") });
    });
  };
  return (
    <Region title={t("signIn.withProvider")} level={headingLevel}>
      <ContentStack>
        {error && (
          <Notice
            status={error.kind === "throttled" ? "warning" : "error"}
            announcement={error.kind === "throttled" ? "status" : "alert"}
            title={error.title}
          />
        )}
        <Actions>
          {providers.map((provider, index) => (
            <Button
              key={provider.kind}
              variant={index === 0 && !secondary ? "primary" : "secondary"}
              label={t("signIn.continueWith", { name: provider.label ?? t("signIn.google") })}
              isLoading={leaving === provider.kind}
              isDisabled={Boolean(leaving) && leaving !== provider.kind}
              onClick={() => start(provider.kind)}
            />
          ))}
        </Actions>
      </ContentStack>
    </Region>
  );
}
