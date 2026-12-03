import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useEffect, useRef, useState } from "react";
import "./identifiers.css";

/** DESIGN.md: identifiers longer than this are middle-truncated. */
const TRUNCATE_ABOVE = 16;
/** Characters kept at each end of a truncated identifier. */
const KEPT_EDGE = 6;
/** Longest algorithm prefix (`sha256:`) kept in front of a truncated digest. */
const PREFIX_LENGTH = 8;
/** How long the copied confirmation stays visible, in milliseconds. */
const COPIED_FEEDBACK_MS = 2000;

export function middleTruncate(value: string) {
  if (value.length <= TRUNCATE_ABOVE) return value;
  const separator = value.indexOf(":");
  const prefix = separator > 0 && separator < PREFIX_LENGTH ? value.slice(0, separator + 1) : "";
  const body = value.slice(prefix.length);
  if (body.length <= TRUNCATE_ABOVE) return value;
  return `${prefix}${body.slice(0, KEPT_EDGE)}…${body.slice(-KEPT_EDGE)}`;
}

/** A long machine identifier in monospace, middle-truncated, with a copy control named for what it copies. */
export default function TruncatedIdentifier({ value, copyLabel }: { value: string; copyLabel: string }) {
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  async function copy() {
    let outcome: "copied" | "failed" = "copied";
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      outcome = "failed";
    }
    setCopied(outcome);
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setCopied("idle"), COPIED_FEEDBACK_MS);
  }

  return (
    <HStack as="span" gap={1} vAlign="center" className="truncated-identifier">
      <span title={value}><Code><bdi>{middleTruncate(value)}</bdi></Code></span>
      <IconButton
        label={copyLabel}
        tooltip={copied === "copied" ? "Copied" : copied === "failed" ? "Could not copy" : copyLabel}
        variant="ghost"
        size="sm"
        icon={<Icon icon={copied === "copied" ? "check" : copied === "failed" ? "close" : "copy"} />}
        onClick={() => void copy()}
      />
    </HStack>
  );
}
