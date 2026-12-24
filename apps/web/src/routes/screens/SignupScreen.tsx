import { BackLink } from "../../ui/layout/BackLink";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { isRecord } from "../../shared/decoders";
import { withRequestTimeout } from "../../shared/timeouts";
import { useDocumentTitle } from "../../ui/documentTitle";
import { ActionLink, Actions, ContentStack, Notice, SignInFrame } from "../../ui/layout";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { codeFromFragment } from "../../workspace-session/signInLink";
import { useProductAccent, usePublicAppearanceMenu } from "../publicAppearance";

type Step = "form" | "sent" | "confirm" | "approvedNext" | "expired";
type Failure = "failed" | "invalid" | "limited" | "confirmFailed";

const SHORT_LIMIT_SECONDS = 15 * 60;

class PolicyLimit extends Error {}

async function readPolicy(signal: AbortSignal) {
  const response = await fetch("/api/signup", { credentials: "omit", cache: "no-store", signal });
  if (response.status === 429) throw new PolicyLimit();
  if (!response.ok) throw new Error();
  const data: unknown = await response.json();
  if (!isRecord(data) || typeof data.approvalRequired !== "boolean") throw new Error();
  return data.approvalRequired;
}

function validName(value: string) {
  return value.trim() && [...value.trim()].length <= 160
    && !/[\p{Cc}\u061c\u200e-\u200f\u2028-\u202e\u2066-\u206f\ufeff]/u.test(value);
}

export default function SignupScreen() {
  const { t, i18n } = useTranslation("signup");
  const appearanceMenu = usePublicAppearanceMenu();
  useProductAccent();
  const policy = useQuery({ queryKey: ["company-signup-policy"], queryFn: ({ signal }) => readPolicy(signal), retry: false });
  const [token, setToken] = useState(() => codeFromFragment(window.location.hash, "confirm"));
  const [step, setStep] = useState<Step>(() => token ? "confirm" : window.location.hash ? "expired" : "form");
  const [company, setCompany] = useState("");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [attempted, setAttempted] = useState(false);
  const [failure, setFailure] = useState<Failure>();
  const [longWait, setLongWait] = useState(false);
  const [busy, setBusy] = useState(false);
  const sending = useRef(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const title = policy.isError ? t(policy.error instanceof PolicyLimit ? "limited" : "unavailable") : t(step);
  useDocumentTitle(title);

  useEffect(() => {
    if (window.location.hash) window.history.replaceState(window.history.state, "", window.location.pathname);
  }, []);
  useEffect(() => {
    if (!policy.isPending) heading.current?.focus();
  }, [step, policy.isPending]);

  const errors = {
    company: !validName(company),
    name: !validName(name),
    email: !/^[^@\s]+@[^@\s]+\.[^@\s]+$/u.test(email.trim()),
  };
  function fieldError(field: keyof typeof errors) {
    return attempted && errors[field] ? { type: "error" as const, message: t(`${field}Error`) } : undefined;
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (sending.current) return;
    setFailure(undefined);
    if (step === "form") {
      setAttempted(true);
      if (Object.values(errors).some(Boolean)) {
        const index = Object.values(errors).findIndex(Boolean);
        event.currentTarget.querySelectorAll("input")[index]?.focus();
        return;
      }
    }
    sending.current = true;
    setBusy(true);
    const confirming = step === "confirm";
    try {
      const response = await fetch(confirming ? "/api/signup/confirm" : "/api/signup", {
        method: "POST",
        credentials: "omit",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(confirming ? { token } : { company, name, email: email.trim(), language: i18n.language }),
        signal: withRequestTimeout(),
      });
      if (response.status === 429) {
        setLongWait(Number(response.headers.get("Retry-After")) > SHORT_LIMIT_SECONDS);
        setFailure("limited");
      } else if (response.status === 400 && confirming) {
        setToken(undefined);
        setStep("expired");
      } else if (response.status === 400) setFailure("invalid");
      else if (response.status === 202) {
        setToken(undefined);
        setStep(confirming ? "approvedNext" : "sent");
      } else setFailure(confirming ? "confirmFailed" : "failed");
    } catch {
      setFailure(confirming ? "confirmFailed" : "failed");
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }

  function restart() {
    setEmail("");
    setAttempted(false);
    setFailure(undefined);
    setStep("form");
  }

  return (
    <SignInFrame appearanceMenu={appearanceMenu}>
      <Heading level={1} ref={heading} tabIndex={-1} aria-live="polite">{title}</Heading>
      {policy.error instanceof PolicyLimit && <Text as="p">{t("wait")}</Text>}
      {policy.isPending ? <RegionSkeleton label={title} rows={3} /> : policy.isError ? (
        <Actions>
          <Button variant="primary" label={t("retry")} onClick={() => void policy.refetch()} />
          <BackLink href="/" label={t("return")} />
        </Actions>
      ) : step === "form" || step === "confirm" ? (
        <form noValidate onSubmit={(event) => void submit(event)}>
          <ContentStack>
            {step === "form" ? (
              <FormLayout defaultOptionality="required">
                <TextInput label={t("company")} autoComplete="organization" value={company} onChange={setCompany}
                  isRequired isDisabled={busy} status={fieldError("company")} />
                <TextInput label={t("name")} autoComplete="name" value={name} onChange={setName}
                  isRequired isDisabled={busy} status={fieldError("name")} />
                <TextInput label={t("email")} autoComplete="email" type="email" inputMode="email" value={email}
                  onChange={setEmail} isRequired isDisabled={busy} status={fieldError("email")}
                  labelTooltip={t(policy.data ? "approvalHint" : "emailHint")} />
              </FormLayout>
            ) : <Text as="p">{t("confirmBody")}</Text>}
            {failure && <Notice status="error" title={t(failure)} description={failure === "limited" ? t(longWait ? "waitHour" : "wait") : undefined} />}
            <Actions>
              <Button variant="primary" type="submit" isLoading={busy} label={t(step === "confirm" ? "verify" : "send")} />
              <ActionLink href="/" label={t("signIn")} />
            </Actions>
          </ContentStack>
        </form>
      ) : (
        <ContentStack>
          <Text as="p">{step === "sent" ? t("sentBody", { email: email.trim() })
            : step === "expired" ? t("expiredBody") : t(policy.data ? "review" : "invitation")}</Text>
          <Actions>
            {step !== "approvedNext" && <Button variant="secondary" label={t(step === "sent" ? "edit" : "restart")} onClick={restart} />}
            <BackLink href="/" label={t("return")} />
          </Actions>
        </ContentStack>
      )}
    </SignInFrame>
  );
}
