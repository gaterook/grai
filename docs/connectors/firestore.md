# Cloud Firestore

Documents, collections, queries and counts on Cloud Firestore. Changes wait for approval.

## What you can ask

- “How many users have finished the setup?” Runs at once
- “Do my new security rules compile?” Runs at once
- “Set the plan of this user to pro.” Waits for you

## Connect

1. Ask your AI app: **“Connect Cloud Firestore through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Cloud Firestore**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- List Firestore collections `firestore_list_collections`: Collection IDs at the root of the database or under one document, as far as agents may use them. Pages with nextCursor.
- Read a Firestore document `firestore_get_document`: One document by its path, such as users/alice: its fields as plain JSON and its create and update times.
- Query a Firestore collection `firestore_query`: Documents of one collection, or of every collection with one ID, with where filters, orderBy and a limit. Pages with nextCursor.
- Count Firestore documents `firestore_count`: Counts the documents of one collection, or of every collection with one ID, that match where filters, without reading them; or sums or averages a numeric field over them. A count stops at upTo, at most 100000; one that reaches it means at least that many.
- List composite indexes `firestore_list_indexes`: Read composite indexes of one permitted collection group.
- Read deployed Firestore rules `firestore_read_rules`: Get the rule source deployed for this database.
- Check Firestore rules syntax `firestore_check_rules`: Compile proposed rules source. No test cases run or documents are read.

### Waits for you (Changes)

- Change a Firestore document `firestore_write`: Creates, sets, updates or deletes one document. You approve the exact write.
- Change Firestore documents in one batch `firestore_batch_write`: Creates, sets, updates or deletes up to 100 documents in one atomic commit: all of the writes apply, or none. You approve the exact batch.
- Create a composite index `firestore_create_index`: Start building a composite index with approved fields and query scope.
- Delete a composite index `firestore_delete_index`: Delete the approved index ID of one permitted collection group.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Connection (3)

| Setting | Default | What it does |
| --- | --- | --- |
| Collections |  | The collections agents may use. An ID such as orders or audit-* allows every collection with that ID, collection-group queries included; a path such as /orders or users/*/orders allows the collections at that path (* is one ID, ** any number). Empty: every collection the credentials may read. |
| Database | (default) | The Firestore database ID: (default) for the project's default database. |
| Project (Required) |  | The ID of the Google Cloud project that holds the database. |

Credentials (5)

| Setting | Default | What it does |
| --- | --- | --- |
| Service account to impersonate |  | Recommended: each token is borrowed for a few minutes and limited to Datastore and Firestore. Grant roles/datastore.viewer, or roles/datastore.user for approved changes. Empty: calls use the sign-in or key itself. |
| Token lifetime | 900 s | How long a borrowed token of the service account to impersonate lasts. |
| Billed project |  | The project whose API quota the calls use (x-goog-user-project); needs serviceusage.services.use. Empty: the credentials' own. |
| Authentication (Required) | Existing Google sign-in | Uses Application Default Credentials (ADC) on this computer. If sign-in is missing or expired, test the connection and choose Sign in with Google, or run gcloud auth application-default login in a terminal. Choices: Existing Google sign-in (ADC), Service account key (JSON) |
| Service account key (Secret) |  | Only if “Authentication” is “Service account key (JSON)” |

Advanced (1)

| Setting | Default | What it does |
| --- | --- | --- |
| Firestore emulator |  | Dev connections only: the Firestore emulator of the Firebase Local Emulator Suite on this computer, such as http://localhost:8080. Requests go there instead of Google, without Google credentials, with the emulators' admin token, so its security rules don't apply. Only you set it: an AI import can't. |
