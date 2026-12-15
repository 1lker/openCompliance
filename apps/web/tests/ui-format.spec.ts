import { expect, test } from "@playwright/test";
import {
  formatDate,
  formatDateTime,
  formatLateness,
  parseInstant,
  UNAVAILABLE_DATE_TEXT,
} from "../src/ui/format";
import { IDENTIFIER_MAX_LENGTH, truncateMiddle } from "../src/ui/truncate";

test.describe("shared date format", () => {
  test("reads the UTC day at its boundaries", () => {
    expect(formatDate("2026-12-03T00:00:00Z")).toBe("3 Dec 2026");
    expect(formatDate("2026-12-03T23:59:59.999999Z")).toBe("3 Dec 2026");
    expect(formatDate("2026-12-04T00:00:00Z")).toBe("4 Dec 2026");
    expect(formatDate("2026-12-31T23:59:00Z")).toBe("31 Dec 2026");
    expect(formatDate("2027-01-01T00:00:00Z")).toBe("1 Jan 2027");
  });

  test("converts an offset to UTC before reading the day", () => {
    expect(formatDate("2026-12-04T01:30:00+03:00")).toBe("3 Dec 2026");
    expect(formatDateTime("2026-12-04T01:30:00+03:00")).toBe("3 Dec 2026, 22:30 UTC");
    expect(formatDate("2026-12-02T22:30:00-03:00")).toBe("3 Dec 2026");
  });

  test("takes a date without a time, or an instant without a zone, as UTC", () => {
    expect(formatDate("2027-02-12")).toBe("12 Feb 2027");
    expect(formatDateTime("2026-12-03T23:30:00")).toBe("3 Dec 2026, 23:30 UTC");
    expect(parseInstant("2026-12-03T23:30:00")?.toISOString()).toBe("2026-12-03T23:30:00.000Z");
  });

  test("prints a time as hours and minutes in UTC, never seconds or fractions", () => {
    expect(formatDateTime("2026-12-03T09:00:00Z")).toBe("3 Dec 2026, 09:00 UTC");
    expect(formatDateTime("2026-12-03T09:00:59.999999Z")).toBe("3 Dec 2026, 09:00 UTC");
    expect(formatDateTime("2026-12-03T00:05:00Z")).toBe("3 Dec 2026, 00:05 UTC");
    expect(formatDateTime("2026-12-03T23:59:59Z")).toBe("3 Dec 2026, 23:59 UTC");
  });

  test("drops fractions at every recorded precision, so one moment reads the same wherever it is shown", () => {
    const readings = [
      "2026-12-04T06:00:00Z",
      "2026-12-04T06:00:00.000000Z",
      "2026-12-04T06:00:00.123456Z",
      "2026-12-04T06:00:59.999999Z",
      "2026-12-04T09:00:30.5+03:00",
      "2026-12-04T06:00:30",
    ];
    expect(new Set(readings.map(formatDateTime))).toEqual(new Set(["4 Dec 2026, 06:00 UTC"]));
  });

  test("a calendar date has no time to show, while an instant at midnight keeps its time", () => {
    expect(formatDateTime("2026-12-20")).toBe("20 Dec 2026");
    expect(formatDateTime("2026-12-20")).not.toContain("UTC");
    expect(formatDateTime("2026-12-20T00:00:00Z")).toBe("20 Dec 2026, 00:00 UTC");
    expect(formatDateTime("2026-12-20T00:00:00.000000Z")).toBe("20 Dec 2026, 00:00 UTC");
  });

  test("names every month the same way in every browser", () => {
    const months = Array.from({ length: 12 }, (_, index) =>
      formatDate(`2026-${String(index + 1).padStart(2, "0")}-15`).split(" ")[1],
    );
    expect(new Set(months).size).toBe(12);
    expect(months.every((month) => month?.length === 3)).toBe(true);
    expect(formatDate("2026-09-03")).toBe("3 Sep 2026");
  });

  test("says so when a value cannot be read instead of printing it", () => {
    expect(formatDate("not a date")).toBe(UNAVAILABLE_DATE_TEXT);
    expect(formatDateTime("")).toBe(UNAVAILABLE_DATE_TEXT);
    expect(parseInstant("2026-13-45")).toBeNull();
  });

  test("words lateness in whole UTC days behind the clock it is given", () => {
    const asOf = "2026-12-03T09:00:00Z";
    expect(formatLateness("2026-12-03", asOf)).toBeNull();
    expect(formatLateness("2026-12-03T23:00:00Z", asOf)).toBeNull();
    expect(formatLateness("2026-12-10", asOf)).toBeNull();
    expect(formatLateness("2026-12-02", asOf)).toBe("1 day late");
    expect(formatLateness("2026-11-28", asOf)).toBe("5 days late");
    expect(formatLateness("2026-12-02T23:59:00Z", "2026-12-03T00:01:00Z")).toBe("1 day late");
    expect(formatLateness("garbage", asOf)).toBeNull();
  });
});

test.describe("identifier truncation", () => {
  const digest = `sha256:4be1a0${"7f6d9c2e51b83a0f4c7d29e6b1a5c38d70f4e92b6a1c05d83e7f2a"}c09a`;

  test("keeps both ends of a long digest and drops the middle", () => {
    const shown = truncateMiddle(digest);
    expect(shown).toBe("sha256:4be1a0…c09a");
    expect(shown.length).toBeLessThan(digest.length);
    expect(digest.startsWith(shown.split("…")[0] ?? "")).toBe(true);
    expect(digest.endsWith(shown.split("…")[1] ?? "")).toBe(true);
  });

  test("keeps the start and the end of a value with no prefix", () => {
    const shown = truncateMiddle("northwind-payments-api-production");
    expect(shown).toBe("northw…tion");
  });

  test("leaves a value of the maximum length whole", () => {
    const value = "a".repeat(IDENTIFIER_MAX_LENGTH);
    expect(truncateMiddle(value)).toBe(value);
    expect(truncateMiddle("CC8.1")).toBe("CC8.1");
  });

  test("never returns a value that is longer than the one it was given", () => {
    const value = "sha256:abcdefghij";
    expect(value.length).toBeGreaterThan(IDENTIFIER_MAX_LENGTH);
    expect(truncateMiddle(value)).toBe(value);
  });
});
