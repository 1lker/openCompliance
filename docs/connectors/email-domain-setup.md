# Email domain setup

The Email domains connector reads the public DNS records of the domains an organization sends mail from. It needs no credentials, no provider account and no deployment setting. The API server only needs outbound DNS through its operating system resolver. It runs only in private workspaces; the public demo has no email domains.

1. Open **Email domains** and choose **Add domain**. Enter the domain, for example `example.com`; enter an international name in its `xn--` form, which the form shows when you type the name in its own script. For a domain that never sends mail (a parked domain), tick **This domain never sends mail**.
2. List the DKIM selectors each sending domain signs with, one per line or separated by commas. DNS cannot list them, so enter the ones your mail platform publishes. Google Workspace uses `google` unless the Admin console shows another. Microsoft 365 uses `selector1` and `selector2`. A domain with no selector still gets its SPF and DMARC tests; its DKIM tests report insufficient evidence until a selector is added.
3. Choose **Run now** to read every listed domain. Nothing runs on its own until you choose **Enable schedule** and save an interval (the form offers 24 hours; 1 to 168 hours are accepted). Every listed domain is then read again after each interval, and **Edit schedule** changes it.

Each domain shows one result per test: SPF record published, SPF fails unapproved senders, SPF within the 10-lookup limit, DKIM key published, DKIM key strength (RSA keys of 2048 bits or more), DMARC record published, DMARC policy reject, DMARC subdomain policy, DMARC aggregate and failure report addresses, DMARC report destinations authorised, and, for parked domains, a record set that refuses all mail. A DMARC policy counts as reject only when the record carries neither `t=y`, a `pct` below 100 nor an `sp` or `np` tag that is not a policy (such as a mistyped `rejct`), also for subdomains and parked domains. Without an `sp` tag the domain's own policy applies to its subdomains, so `p=none` or `p=quarantine` fails that test too. An SPF record with a term that is not valid SPF fails, because receivers return a permanent error for the whole record. Open a result to see the records as read, where and when they were read, and how to fix it. Each run is recorded as Evidence checks through the shared connector contract, so results can be reviewed, linked to controls and exported like any other check.

A lookup that fails or times out is insufficient evidence, never a pass. A run reads for at most the run lease that scheduled GitHub collection uses (180 seconds); a name it could not read by then is insufficient evidence, and the run still records what it read. Another run can start only when that lease has ended, and only the newest run records. The DNSSEC status of each domain is shown where the resolver can determine it: validated, not signed, or not determinable. Not determinable is never reported as signed. A resolver that cannot carry DNSSEC data still answers the record lookups.

## Check it works

1. Add a domain you control and run it. The screen should list the domain with a result for each test and the time of the last run.
2. Publish or change a record in DNS (for example set a DMARC policy to `reject`), wait for the record's TTL to pass, choose **Run now** and confirm the matching result changes.
3. To see a failed lookup, run the domain while the server cannot reach DNS. The results read insufficient evidence and the last run is marked as incomplete.

The deployment kit needs no change: there are no environment variables, secrets or overlay files for this connector.
