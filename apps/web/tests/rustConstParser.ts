import { readFileSync } from "node:fs";
import { join } from "node:path";

export type RustConstAliasTarget = { relativePath: string; constName: string };

const RUST_DECIMAL_LITERAL = /^\d+(?:_\d+)*$/;

function stripRustCommentsAndStrings(source: string): string {
  const out: string[] = [];
  let i = 0;
  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < source.length && source[i] !== "\n") i += 1;
      out.push(" ");
      continue;
    }

    if (ch === "/" && next === "*") {
      let depth = 1;
      i += 2;
      while (i < source.length && depth > 0) {
        if (source[i] === "/" && source[i + 1] === "*") {
          depth += 1;
          i += 2;
        } else if (source[i] === "*" && source[i + 1] === "/") {
          depth -= 1;
          i += 2;
        } else {
          if (source[i] === "\n") out.push("\n");
          i += 1;
        }
      }
      out.push(" ");
      continue;
    }

    const prev = i > 0 ? source[i - 1]! : "";
    if (!/[A-Za-z0-9_]/.test(prev)) {
      const prefixLen = ch === "r" ? 1 : (ch === "b" || ch === "c") && next === "r" ? 2 : 0;
      if (prefixLen > 0) {
        let j = i + prefixLen;
        while (source[j] === "#") j += 1;
        if (source[j] === '"') {
          const hashes = j - (i + prefixLen);
          i = j + 1;
          const closing = `"${"#".repeat(hashes)}`;
          const end = source.indexOf(closing, i);
          if (end === -1) {
            i = source.length;
          } else {
            for (let k = i; k < end; k += 1) {
              if (source[k] === "\n") out.push("\n");
            }
            i = end + closing.length;
          }
          out.push(" ");
          continue;
        }
      }
    }

    if (ch === '"') {
      i += 1;
      while (i < source.length) {
        const c = source[i]!;
        if (c === "\\") {
          i += 2;
          continue;
        }
        if (c === "\n") out.push("\n");
        i += 1;
        if (c === '"') break;
      }
      out.push(" ");
      continue;
    }

    if (ch === "'") {
      if (next === "\\") {
        i += 2;
        while (i < source.length && source[i] !== "'") {
          if (source[i] === "\\") i += 2;
          else i += 1;
        }
        if (source[i] === "'") i += 1;
        out.push(" ");
        continue;
      }
      if (next !== undefined && next !== "\n" && source[i + 2] === "'") {
        i += 3;
        out.push(" ");
        continue;
      }
    }

    out.push(ch);
    i += 1;
  }
  return out.join("");
}

function parseRustDecimal(token: string, rawExpr: string, context: string): number {
  if (!RUST_DECIMAL_LITERAL.test(token)) {
    throw new Error(`Unsupported usize expression "${rawExpr}" (factor "${token}") for ${context}`);
  }
  const value = Number(token.replaceAll("_", ""));
  if (!Number.isSafeInteger(value)) {
    throw new Error(`Unsafe integer in usize expression "${rawExpr}" for ${context}`);
  }
  return value;
}

export function evaluateRustUsizeExpr(rawExpr: string, context: string): number {
  const trimmed = rawExpr.trim();
  if (trimmed.length === 0) {
    throw new Error(`Empty usize expression for ${context}`);
  }
  let product = 1;
  for (const part of trimmed.split("*")) {
    const factor = parseRustDecimal(part.trim(), trimmed, context);
    if (!Number.isSafeInteger(product * factor)) {
      throw new Error(`Unsafe integer in usize expression "${trimmed}" for ${context}`);
    }
    product *= factor;
  }
  return product;
}

export function parseRustUsizeConstFromSource(
  source: string,
  relativePath: string,
  constName: string,
  resolveAlias?: (rawExpr: string) => number | undefined,
): number {
  const cleaned = stripRustCommentsAndStrings(source);
  const pattern = new RegExp(`\\bconst\\s+${constName}\\s*:\\s*usize\\s*=\\s*([^;]+);`, "g");
  const matches = [...cleaned.matchAll(pattern)];
  if (matches.length === 0) {
    throw new Error(`Could not locate \`const ${constName}: usize\` in ${relativePath}`);
  }
  if (matches.length > 1) {
    throw new Error(`Duplicate \`const ${constName}: usize\` definitions (${matches.length}) in ${relativePath}`);
  }
  const rawExpr = matches[0]?.[1]?.trim() ?? "";
  const aliased = resolveAlias?.(rawExpr);
  if (aliased !== undefined) {
    return aliased;
  }
  return evaluateRustUsizeExpr(rawExpr, `${constName} in ${relativePath}`);
}

export function parseRustUsizeConst(
  repoRoot: string,
  relativePath: string,
  constName: string,
  aliases?: Readonly<Record<string, RustConstAliasTarget>>,
): number {
  const source = readFileSync(join(repoRoot, relativePath), "utf8");
  return parseRustUsizeConstFromSource(source, relativePath, constName, (rawExpr) => {
    const target = aliases?.[rawExpr];
    return target ? parseRustUsizeConst(repoRoot, target.relativePath, target.constName) : undefined;
  });
}
