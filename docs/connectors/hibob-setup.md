# HiBob setup

The HiBob connector reads the people of one HiBob (Bob) company with a service user that may only view four fields, and evaluates **HiBob people roster is complete** (`hibob.roster-complete@1`): every active person must have a work email recorded, every person must have a lifecycle status the check recognizes, and every person must have been read, people who left included. The roster then feeds the leaver and account-linking tests of other connectors, as BambooHR, Deel, Personio and Rippling do.

Each run calls one address, `POST https://api.hibob.com/v1/people/search`, which is HiBob's way to read people. Redirects are disabled and nothing is written to HiBob. The connector keeps each person's ID, work email, lifecycle status, start date and termination date. It never asks for names, pay, health, time off, documents or any other field. Like the other enterprise connectors it refuses to start in public demo mode. HiBob sandbox companies are not supported.

An administrator can connect it from **Connectors** > **HiBob** > **Connect** in the app, or with the settings below.

## Connect HiBob step by step

The **Connect HiBob** form asks for **Service user ID** and **Service user token**. You need a HiBob administrator account. The names of the menus can differ a little between HiBob versions.

1. In HiBob, open **Settings** > **Integrations** > **Service users** and create a [service user](https://apidocs.hibob.com/docs/api-service-users) named `Open Compliance`. Copy its **ID** and **token**. HiBob shows the token only once.
2. Open **Settings** > **Account** > **Permission groups** and create a permission group for service users. Add the new service user to it. A new service user may see nothing until it is in a group.
3. Under **Access data for**, select people by condition and remove the condition **Lifecycle status equals Employed**. With that condition HiBob hides everyone who left, and people on leave too, and the leaver tests of other connectors would have nothing to compare with.
4. Under **People's data**, allow only **View**, and only for these fields:

   | Field in HiBob | Field ID | Why it is needed |
   | --- | --- | --- |
   | **Email** | `root.email` | Check that every active person has a work email, and match people to their accounts |
   | **Lifecycle status** | `internal.lifecycleStatus` | Tell who is employed, on leave, hired but not started, or has left |
   | **Start date** | `work.startDate` | Know when each person joined |
   | **Termination date** | `internal.terminationDate` | Know when each person left |

   HiBob's public documentation does not list the ID of **Termination date**. If the connector keeps naming that field although the group may view it, the ID may be a different one in your company: please report it. The result stays insufficient evidence until then.

   Where HiBob grants a whole section instead of one field, allow **View** for the section that holds the field and nothing else. Do not allow **Edit**, and do not allow pay, health, personal or time off sections.
5. In Open Compliance, open **Connectors** > **HiBob**, choose **Connect HiBob**, fill both values and choose **Save and connect**.

Connected looks like this: the **HiBob** row on **Connectors** reads **Connected**, and the roster check shows a result.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own HiBob company with its own service user, and no other workspace can see or use them.

When you remove the settings, turn the connector off or disconnect it, the people it listed no longer count in the tests about people. After you connect it again, those tests wait for the next read. The same holds when you enter another service user ID, also one of the same company.

## When the result is insufficient evidence

HiBob answers without an error when the service user may not see something, so the connector looks for what is missing:

- **HiBob showed the service user no people.** The service user is not in a permission group yet, or **Access data for** selects nobody.
- **HiBob did not show these fields.** The permission group lacks **View** for one of the four fields. The connector page shows which one.
- **HiBob showed no one who left.** Either the condition in step 3 is still there, or nobody has left your company yet. Remove the condition first, because it hides people on leave too. Then, if nobody has left, open the settings of the roster test and set **Nobody has left yet** to **True**. Once HiBob shows someone who left, the setting makes no difference.
- **HiBob no longer shows people an earlier run read.** With the condition in step 3 still in place, HiBob drops a person who leaves without saying so. While HiBob shows no one who left, **Nobody has left yet** then does not count, on this run and the next ones, also after you change the service user or connect again. Remove the condition: people on leave come back and the ones who left are shown. The test then records insufficient evidence until everybody is back, also once HiBob shows others who left. If somebody is still missing, check under **Access data for** that the service user may see everyone. If their record was deleted in HiBob, see [A record that was deleted in HiBob](#a-record-that-was-deleted-in-hibob).
- **HiBob did not accept the search.** One of the four fields may not exist in your HiBob, or the service user may not use it.
- **A lifecycle status the check does not recognize.** The check knows the statuses HiBob documents: Hired, Employed, Leave, Parental leave, Garden leave and Terminated.

In these cases no roster is published for that run, with two exceptions: a person with an unrecognized status, and, once HiBob shows someone who left, a person who is no longer shown. The roster lists both with an unknown status. A missing person who was last read as having left stays a leaver.

While somebody has an unknown status, or no roster is published, the tests that need it record insufficient evidence instead of deciding on part of the people. These are the tests for accounts of people who left, for screening of new hires and for annual training. The recorded check names up to 20 of the missing people and gives the total. A missing person whose work email now belongs to someone HiBob shows is left off the roster, because the account is that person's now. The test still records insufficient evidence, because an address can be given to somebody else after its owner left, and its result names them and says what to do. The recorded check also names people who left without a termination date in HiBob.

## A record that was deleted in HiBob

A missing person stays on the list until HiBob shows them again or an administrator has their details erased here. So for a record that is gone from HiBob for good, such as a withdrawn offer, a test profile or an erased person, open a request under **Privacy → Data subject requests** and use **Execute evidence erasure**:

- **The person is in People.** Record there first that they left. Then erase their entry in People. The stored HR roster `hibob` keeps their details until the next run: up to a week with the usual schedule, and for as long as no run comes when the schedule is off. Erase the roster as well to clear it at once.
- **The person is not in People, or somebody else there has their work email now.** Erase the HR roster `hibob`. This settles everybody HiBob no longer shows, and everybody it read as having left. People who still work for you stay expected. Do the same when you connected a different company.

Before you erase, check that each missing person is really gone and not only hidden, and that their accounts are closed: the tests no longer look for them afterwards.

The next runs do not carry these people over, unless HiBob shows them as working for you again. Somebody HiBob still lists as having left is on the roster until HiBob removes them, and then goes for good. An erasure ends a run that is under way, because it may already have read the person; the run is then repeated at once if the schedule is on. To recognize them, Open Compliance keeps a list of their HiBob IDs and the time of the erasure.

The erasure does not change the recorded results of earlier runs. They keep each person's HiBob ID, work email, lifecycle status, and start and termination dates, because they are the evidence of what a run read, and a workspace export contains them.

## How people are read

A person who is employed or on any kind of leave, garden leave included, is active. A hired person has not started yet. A terminated person is a leaver from the moment HiBob says so. People who left and people who have not started are counted and left out of scope of the email check.

The connector first lists the ID of every person, then reads the fields of 200 people at a time, as HiBob recommends for large companies. HiBob allows 50 of these requests a minute. When HiBob asks to wait, the connector waits, within the run's three-minute budget. When a listed person does not come back, the run counts as incomplete.

When more than one HR system is connected, their rosters are combined and people whose records disagree are reported, not guessed.

## Replace the token

A service user has one token. When you replace it in HiBob the old one stops working, so open **Connectors** > **HiBob** right after, choose **Edit connection** and enter the new token. A wrong token is refused and the saved one stays. To read with another service user, change the ID and enter its token too. The run that follows the save shows whether they work.

## HiBob settings

| Setting | Value |
| --- | --- |
| `OPEN_COMPLIANCE_HIBOB_WORKSPACE` | The private workspace ID that owns the connector (never `demo`) |
| `OPEN_COMPLIANCE_HIBOB_SERVICE_USER_ID` | The ID of the service user |
| `OPEN_COMPLIANCE_HIBOB_TOKEN_FILE` | Path to the regular file holding the service user's token (<= 64 KiB) |

With Docker Compose, `compose.yaml` forwards all three variables and `deploy/compose/hibob.yaml` mounts the token file read-only at `/run/secrets/hibob_token`.
