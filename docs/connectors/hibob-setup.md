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

## When the result is insufficient evidence

HiBob answers without an error when the service user may not see something, so the connector looks for what is missing:

- **HiBob showed the service user no people.** The service user is not in a permission group yet, or **Access data for** selects nobody.
- **HiBob did not show these fields.** The permission group lacks **View** for one of the four fields. The connector page shows which one.
- **HiBob showed no one who left.** Either the condition in step 3 is still there, or nobody has left your company yet. Remove the condition first, because it hides people on leave too. Then, if nobody has left, open the settings of the roster test and set **Nobody has left yet** to **True**. Once HiBob shows someone who left, the setting makes no difference.
- **HiBob no longer shows people an earlier run read.** With the condition in step 3 still in place, HiBob drops a person who leaves without saying so. While HiBob shows no one who left, **Nobody has left yet** then does not count, on this run and the next ones, also after you change the service user or connect again. Remove the condition: people on leave come back and the ones who left are shown. If a record was deleted in HiBob, or you connected a different company, the result stays insufficient evidence until HiBob shows the first person who left. After that the test can pass, and the roster still lists each missing person: as a leaver if they were last read as one, and otherwise with an unknown status. The leaver tests of other connectors then stay at insufficient evidence until that person is shown again. No setting in Open Compliance settles this today. A person whose work email belongs to someone who is shown is left off, because the account is that person's. The recorded check names up to 20 of the missing people and gives the total.
- **A lifecycle status the check does not recognize.** The check knows the statuses HiBob documents: Hired, Employed, Leave, Parental leave, Garden leave and Terminated.

In these cases no roster is published for that run, with two exceptions: a person with an unrecognized status, and, once HiBob shows someone who left, a person who is no longer shown. Both are published as neither active nor left. Tests that need the roster then record insufficient evidence instead of deciding on part of the people.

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
