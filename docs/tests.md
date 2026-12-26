# Tests and exceptions

**Tests** lists every check the connected sources can answer, with its latest result and its owner. A test's page opens with what its last run found. A test that reads several repositories or accounts lists each with its own state. The page also says what the test checks, when it passes, and which controls and requirements it supports.

## Read a result

| Result | Means |
| --- | --- |
| Passed | Every item the test read met the rule, and the run read everything it needed. |
| Failed | At least one item did not meet the rule. The test names the items and how to fix them. |
| Insufficient evidence | The run could not decide: a permission, a setting or part of the data was missing. It is never counted as a pass. |
| Not applicable | The source has nothing the rule applies to, or everything it has was [left out](#leave-one-resource-out). |
| No current result | No run has a result that still counts. |

A pass stops counting when it is more than 8 days old, or when its connector was disconnected, turned off or pointed at another account. A failure stays until a later run replaces it. When a repository, subscription, project, email domain or account is no longer read, its failures stop counting too. The old results of a GitHub, GitLab, Bitbucket or Azure DevOps account you moved away from are the exception and stay. [The API guide](api.md) has the exact rules.

A test that needs a value of yours, such as the days allowed for a fix, shows it under **Settings** on its page. A setting without a published default starts empty, and the test records insufficient evidence until you set it. A change applies from the next run.

A test your plan or setup can never answer, for example because the product is not in use, can be decided instead: a member who may approve chooses **Mark as not applicable** on the test or its check and writes why. It then counts as neither passed nor failed. The decision, its reason and its history stay on the test and on each of its checks, also for an auditor. A test that only waits for a setting, a permission or a list of people cannot be marked. **Take back** undoes it, and it ends by itself when a later run passes or fails.

## When a pass proves a fix

A later pass proves a failure fixed only when its run tested again what had failed. For these connectors a run records what it did not test again:

- **AWS**: a server that is stopped, in the tests that judge only running servers; a GuardDuty detector or a Systems Manager association in a Region where servers exist but none of them runs; anything in a Region the connector no longer reads
- **Google Cloud**: a virtual machine that is not running, VM Threat Detection while machines exist but none of them runs, and an App Engine version that is not serving
- **Azure**: a virtual machine that is not running, in the test of alerts on server logs
- **DigitalOcean**: a Droplet that is switched off
- **MongoDB Atlas**: a cluster that is paused, and a project whose clusters are all paused
- **Render**: a service or database that is suspended, with its disks and custom domains
- **Cloudflare**: a zone that is paused, or that the account holds only as a secondary or internal zone
- **Netlify**: a site that is disabled
- **PagerDuty**: a service that is disabled
- **Snyk**: an open issue of a project that is deactivated, in the test of deadlines
- **GitHub**: a pull request that was merged before its required checks passed. Nothing can undo the merge; it only leaves the period that later runs read

The failure then counts as over, so a new failure gets its own alert and task, but the task is not verified and an accepted exception stays in force. You can close the task without proof, or wait for a run that tests the resource again. A resource the source no longer lists is gone, and a later pass is the proof. In the record of a failure that does not name everything that failed, no single resource can be compared: a pass proves it fixed only when its run skipped nothing that is stopped and read every Region the failed run did.

Runs from before this was recorded still count a later complete pass as the fix. So do the other connectors. A user account that is suspended or disabled is different: its access has ended, so a later pass does prove that failure fixed. A resource that your settings exclude from a test, for example by a tag, is not tested again either: check it yourself before you rely on the fix in an audit.

## Leave one resource out

A trial server or a throwaway bucket can be left out of the tests without touching the rest. Open it under **Assets**, choose **Leave out of tests** in the page menu and write why. This needs both program management and approval, which an administrator has.

- It works from the next run of the AWS connector. Results already recorded do not change.
- What is left out never counts as passed. Every test and check that would have judged it lists it under **Left out of this test**, with the count, the reason, the person and the day. An auditor reads the same.
- A test whose every resource is left out reads **Not applicable**, also when the log groups or the service it reads are in order. What a test finds wrong with a service itself still counts, such as GuardDuty Runtime Monitoring that is off while a left-out server runs, or server log groups confirmed as none while one runs.
- **Test again** on the asset takes the decision back. It also ends when you retire the asset, when AWS stops listing the resource and later lists it again, and when AWS reports another resource ID for a database or Redshift cluster under the same name. The run that finds the other ID still leaves it out, and the next one tests it. A bucket, domain, cache, function or Kubernetes cluster that is deleted and made again under its name between two runs can't be told apart and stays left out.
- A later pass that left out more than the failed run tested does not prove a fix. The task on that failure is not verified by it, and can be closed without proof. A new failure of the same test gets its own alert and task, unless something left out since the old failure is tested again.
- A later run with nothing left to test never proves a fix. It ends an earlier failure in two cases only, and its task can then be closed without proof: everything that failed is now left out, or a service failed that nothing but left-out resources used, such as monitoring that was off, and the run found it in order. Any other failure stays open. So does one that no longer names everything that failed, such as one with more than 100 resources or an unreadable Region, and one on a volume or Inspector finding that was gone before the first run without it. It also stays open while the server that failed is stopped, or while the left-out servers that need the service are stopped.
- A left-out resource that a run does not meet, such as a function without findings, stays left out, and so does a server that is stopped. One that AWS no longer lists does not hold a later pass back as proof.
- A pass speaks only for what its run tested, also when nothing is left out: see [When a pass proves a fix](#when-a-pass-proves-a-fix).

Resources that can be left out today are EC2 servers, EKS clusters, Lambda functions, RDS instances and clusters, S3 buckets, EFS file systems, ElastiCache replication groups, OpenSearch domains, Redshift clusters and CloudFront distributions. Leaving out an RDS cluster also leaves out the encryption and the automated backups of its instances, but their public access is still tested, as are snapshots and AWS Backup. A bucket that your settings name for backups is still tested for Object Lock, and one that holds CloudTrail logs for the protection of those logs. Leaving out a server also leaves out the encryption of the volumes only it uses, and a pass that leaves out a volume which failed on another server before does not prove that one fixed. It does not leave out its backups in AWS Backup or the EMR cluster it belongs to, and leaving out a Kubernetes cluster does not leave out the servers it runs on. How quickly threats that GuardDuty or Security Hub find are handled is still tested for every resource, and so is a Systems Manager association as a whole. Tests you wrote yourself and other clouds always include every resource.

## Choose which tests count

By default only the tests your active frameworks need count, together with the tests that support no framework. An administrator changes this in **Settings → Workspace → Which tests count**:

- **All connectors**: **Needed by my frameworks** or **Every test**.
- One connector: a choice of its own, or **Same as all connectors**. The connectors that follow the general choice are listed when you open the **Same as all connectors** row.

A test that does not count still runs and keeps its results as evidence. It opens no task and sends no alert.

## Act on a failure

The owner of a test answers for its failures. Unless someone chooses another owner on the test's page, that is the owner of the oldest control that uses it.

- **Fix it at the source**, then run the connector again. The test passes only when a new run shows the fix.
- **Open ticket** sends the failure to Linear or Jira after you have read the text ([Open a ticket from a failed test](task-sync.md#open-a-ticket-from-a-failed-test)).
- **Propose exception** accepts a failure for a limited time. Give a reason, an owner and an expiry date at most 12 months away. You can link the risk you accept and the control that compensates for it. An approver decides. Someone who is not independent of it can approve it only by confirming **Approve without an independent approver**, meant for when nobody else can. The app does not check whether somebody else could; every view and export shows the mark. The result stays **Failed** and shows the exception beside it, also in the Tests list, with the date it ends. While it covers the failure, no second exception is offered. It ends on its expiry date, or earlier when the test passes again: then it moves to **Closed** under **Evidence**, **Exceptions**, and covers no later failure.

## Add a test of your own

- **New custom test** builds a test from data the connectors already collected, such as repositories, accounts, cloud resources or devices. Choose the source, the resources it applies to and the conditions each must meet, then **Preview result** before you save. Map it to the controls it checks. It runs after each collection. A fact the source did not report, or a collection that is incomplete or older than 8 days, gives insufficient evidence. So do the devices of JumpCloud after you connect it to another organization, until its first whole read. Under **Compare with another source** the test also looks each resource up in a second source: for example, every Google Workspace account that is not suspended has a person in **People** who is working. Accounts and people match by email, devices by serial number or name, everything else by name; case, doubled spaces and a final dot do not count, and an alias is another address. A name, number or address that several records of one source share matches nothing, nor does a placeholder serial number such as `0` or `Default string`, so what depends on it stays undecided. **People** cannot be compared with the accounts it comes from: when your people come from Google Workspace, every Google Workspace account is also a person. A source can also be one of [your own lists](api.md#records-from-your-own-systems). A list taken from the system it is compared with proves nothing. If either source is missing, incomplete, outdated or empty, the result is insufficient evidence.
- **Define custom rule** is for a check no connector makes, such as a backup restore test. A script reports its results with an API token ([Custom rules and pushed results](api.md#custom-rules-and-pushed-results)).

For who may change settings, propose and approve, see [permissions](permissions.md).
