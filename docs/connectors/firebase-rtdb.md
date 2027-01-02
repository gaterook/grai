# Firebase Realtime Database

Paths, shallow reads and queries on a Firebase Realtime Database. Changes wait for approval.

## What you can ask

- “What is stored under /rooms/lobby?” Runs at once
- “Who may write to /scores? Read the rules.” Runs at once
- “Remove the empty rooms.” Waits for you

## Connect

1. Ask your AI app: **“Connect Firebase Realtime Database through GRAI.”** GRAI opens a form. You can also open it yourself:

   ```
   grai open connect
   ```

2. Choose **Firebase Realtime Database**. Use an account that can only read if you need no changes.

3. Press **Test connection**, then add it.

You type the password in GRAI. The AI app never sees it. GRAI is not installed yet? See the [quickstart](https://grai.gaterook.com/docs/quickstart/).

## Tools

### Runs at once (Reads)

- Read Realtime Database data `rtdb_get`: The data at one path. At the root only the top-level keys, unless you ask otherwise; orderBy with limitToFirst, limitToLast, startAt, endAt or equalTo reads some children. An answer larger than the response size is refused: narrow it.
- Read Realtime Database rules `rtdb_read_rules`: Read the rules active on the configured Realtime Database. Requires whole-database scope.

### Waits for you (Changes)

- Change Realtime Database data `rtdb_write`: Sets, pushes, updates or deletes the data at one path; a push adds a child under a new key and answers with it. You approve the exact request.

You can change this for each tool. See [Tools and approvals](https://grai.gaterook.com/docs/tools/).

## Settings

Credentials (4)

| Setting | Default | What it does |
| --- | --- | --- |
| Service account to impersonate |  | Recommended: each token is borrowed for a few minutes and limited to the Realtime Database. Grant roles/firebasedatabase.viewer, or roles/firebasedatabase.admin for approved changes. Empty: calls use the sign-in or key itself. |
| Token lifetime | 900 s | How long a borrowed token of the service account to impersonate lasts. |
| Authentication (Required) | Existing Google sign-in | Uses Application Default Credentials (ADC) on this computer. If sign-in is missing or expired, test the connection and choose Sign in with Google, or run gcloud auth application-default login in a terminal. Your own sign-in keeps the scopes it was given; a key or an impersonated service account gets firebase.database and userinfo.email. Choices: Existing Google sign-in (ADC), Service account key (JSON) |
| Service account key (Secret) |  | Only if “Authentication” is “Service account key (JSON)” |

Connection (2)

| Setting | Default | What it does |
| --- | --- | --- |
| Database URL (Required) |  | As the Firebase console shows it: https://\<database>.firebaseio.com or https://\<database>.\<region>.firebasedatabase.app. With the Realtime Database emulator, \<database> is the emulator's namespace. |
| Paths |  | The top-level paths agents may use, with everything under them; * matches any characters, such as public-*. Empty: the whole database. |

Advanced (1)

| Setting | Default | What it does |
| --- | --- | --- |
| Realtime Database emulator |  | Dev connections only: the Realtime Database emulator of the Firebase Local Emulator Suite on this computer, such as http://localhost:9000. Requests go there instead of Google, to the namespace Database URL names (its first label), without Google credentials, with the emulators' admin token, so its security rules don't apply. Only you set it: an AI import can't. |
