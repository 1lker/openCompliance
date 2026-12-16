# Concepts

## From a requirement to a control

A framework groups requirements. A control states what your team commits to doing. For example, a change management requirement might be mapped to a control requiring independent approval before merge. One control can support several requirements. Its owner maintains the process and its scope identifies the systems it covers.

## From a source to a result

A connector reads a source. A test applies a rule to observations and records a check. Ask three questions in order.

1. **Health** — Could the connector reach the source?
2. **Coverage** — Did it read the right repositories, time window and history?
3. **Result** — What did the rule establish from those records?

In the [approval example](approval-example.md), one pull request has approval on its final commit and another merged without review. A third lacks dismissal history. That gap leaves insufficient evidence to establish whether an earlier approval still counted.

## From a record to a review

An engagement pins evidence for a particular review. A reviewer examines those records and records a disposition. A passing check answers a narrow technical question. The independent auditor or certification body owns the overall opinion.

See the [glossary](glossary.md) for individual terms.
