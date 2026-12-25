# Incidents, exercises and findings

## Build an incident timeline

In **Incidents**, open the incident and choose **Add timeline entry**. Record when the event occurred, what you observed and what action followed. Distinguish the time of the incident from when the team learned of it. Open the full record to review notification status and outstanding work before closing.

The **Follow-ups** tab lists the follow-up items of every incident's closing review in one place, with their owners.

## Count the reports NIS2 and DORA ask for

You decide whether a law applies to an incident; the app only counts from the times you enter. When NIS2 or DORA is one of your active frameworks, an open incident asks for that decision on its **Authority reports** tab. When the framework is not active, or the incident is closed, choose **NIS2 reporting** or **DORA reporting** in the incident's menu.

| Law | Report | Deadline | Source |
| --- | --- | --- | --- |
| NIS2 | Early warning | 24 hours after you became aware | Directive (EU) 2022/2555, Article 23(4)(a) |
| NIS2 | Incident notification | 72 hours after you became aware; 24 hours when a trust service is affected | Article 23(4)(b) and second subparagraph |
| NIS2 | Final report | One month after the incident notification was sent | Article 23(4)(d) |
| NIS2 | Progress report, when the incident is still ongoing at that time | The same month; the final report then counts one month from the end of handling | Article 23(4)(e) |
| DORA | Initial notification | 4 hours after the incident was classified as major, and at most 24 hours after you became aware. Classified later than those 24 hours: 4 hours after the classification | Delegated Regulation (EU) 2025/301, Article 5(1)(a) and 5(2) |
| DORA | Intermediate report | 72 hours after the initial notification was sent | Article 5(1)(b) |
| DORA | Final report | One month after the intermediate report, or its latest update, was sent | Article 5(1)(c) |

Choose **Record as sent** when a report left. The deadlines that count from it are worked out at once, and the timeline keeps an entry. The next report of each law is in the incident owner's My work. Reports can be recorded after the incident is closed, because a final report is often due later.

The app does not count:

- the national law that puts NIS2 into force in your country, which may ask for more or use other deadlines;
- the extra time some financial entities get when a DORA deadline falls on a weekend or bank holiday (Article 5(4) to (6));
- reports an authority asks for in between.

A changed law changes the deadlines only in a new version of the app. A deadline already counted stays until someone saves that law's times or a report again.

## Record an exercise

Use the **Exercises** tab for a tabletop, a technical restore or a failover. Add the exercise record: its type, the scenario and the result for each target, or the reason a result was not measured. Name the business process it rehearsed, if any: its recovery targets are filled in, and the result shows on the process under **Governance**, **Business impact**. An exercise closes only with its record and at least one follow-up item with an owner. Someone other than the owner approves it. When the owner of an incident or an exercise changes, the timeline says who changed it.

## Assign an external finding

In **Audits → External findings**, give the finding a title and scope. Assign the tester and remediation owner. Use the original report to establish the affected system and track the fix separately. Keep sensitive attachments in [private evidence](evidence-documents.md).

## Verify a fix

Check the remediation owner, due date and fix document. Ask the assigned tester to check the affected scope again and record the outcome. If a previously resolved issue returns, use **Record regression** so the original history remains available.
