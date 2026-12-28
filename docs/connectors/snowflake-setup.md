# Snowflake setup

The Snowflake connector authenticates via key-pair JWT (`KEYPAIR_JWT`) against Snowflake SQL API v2, checks `IS_DATABASE_ROLE_IN_SESSION(...)`, and reads only `SNOWFLAKE.ACCOUNT_USAGE` views (`USERS`, `GRANTS_TO_USERS`, `LOGIN_HISTORY`) without reading customer tables. Each run evaluates **Every active Snowflake user has MFA or single sign-on** (`snowflake.users-mfa-or-sso@1`) and **Snowflake accounts of people who left are disabled** (`snowflake.leavers-disabled@1`). With Docker Compose, `compose.yaml` forwards all six `OPEN_COMPLIANCE_SNOWFLAKE_*` variables and `deploy/compose/snowflake.yaml` mounts the RSA private key PEM file read-only at `/run/secrets/snowflake_private_key`. See [Snowflake setup](../snowflake-setup.md) for the narrowest read-only SQL grants (`SNOWFLAKE.SECURITY_VIEWER` and warehouse `USAGE`), edition notes, and Compose secret overlay (`deploy/compose/snowflake.yaml`).

## Connect Snowflake step by step

The **Connect Snowflake** form asks for **Account identifier**, **User**, **Role**, **Warehouse** and **Private key**.

1. Create a key pair on your computer:

   ```sh
   openssl genrsa 2048 | openssl pkcs8 -topk8 -inform PEM -out open-compliance-snowflake.p8 -nocrypt
   openssl rsa -in open-compliance-snowflake.p8 -pubout -out open-compliance-snowflake.pub
   grep -v -- ----- open-compliance-snowflake.pub | tr -d '\n'; echo
   ```

   The last line prints the public key on one line.
2. In Snowsight, as `ACCOUNTADMIN`, run the SQL in [Snowflake setup](../snowflake-setup.md#create-the-narrowest-read-only-snowflake-role-and-service-user). Paste the printed public key as `RSA_PUBLIC_KEY`, and use one of your warehouses. [Snowflake’s view permissions](https://docs.snowflake.com/en/sql-reference/account-usage) assign `USERS`, `GRANTS_TO_USERS` and `LOGIN_HISTORY` to `SECURITY_VIEWER`. If you granted `GOVERNANCE_VIEWER` and `OBJECT_VIEWER` for an earlier version, [you can take them away](../snowflake-setup.md#required-roles-and-privileges-and-why-each-is-needed).
3. **Account identifier:** in Snowsight, open the account selector, choose **View account details**, and copy **Account identifier**, such as `myorg-myaccount`.
4. In Open Compliance, open **Connectors** > **Snowflake**, choose **Connect Snowflake**. Fill the account identifier, **User** `OPEN_COMPLIANCE_SVC`, **Role** `OPEN_COMPLIANCE_READER`, your warehouse, and for **Private key** choose **Choose file** and pick `open-compliance-snowflake.p8` (or paste all of it). Choose **Save and connect**.
5. Delete the key files from your computer.

Connected looks like this: the **Snowflake** row on **Connectors** reads **Connected** and the two checks show results.

On a [shared installation](../self-hosting.md#deployment-mode) the steps are the same. Each workspace connects its own Snowflake account with its own user and private key, and no other workspace can see or use them.
