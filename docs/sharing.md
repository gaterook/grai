# Sharing

People in your group use a connection of your computer in their own AI app. The password stays with you.

## How it works

Their AI app calls a tool. The call travels encrypted to your computer, your GRAI runs it and sends the masked answer back. So your computer has to be on, with GRAI running. After a restart, open an AI app that uses GRAI or run `grai ui`.

## Share a connection

```
grai open sharing
```

1. Sign in with your email address and the code that GRAI sends you.
2. Press **Create group**, then **Invite member**. GRAI emails the invitation.
3. When the person has joined, press **Share connections**. Choose the connections, the people, the tools and an end, 30 days at most.
4. Check everything under **Review access**. Compare the fingerprint of the other computer by phone or in person, then press **Share**.

At first you approve each call, and you have 100 seconds for it, so keep `grai open approvals` open. You can let tools that only read run at once. In development and stage, **Bypass** also lets changes run without you. In production a change always needs your approval.

## Use a shared connection

Follow the link in the invitation, or see [Join a group](https://grai.gaterook.com/invite/). Compare the fingerprint of the host and press **Accept**. Then ask your AI app for the tools that others share with you.

Your GRAI asks you before it sends a call. You can turn that off for each tool.

## Roles

| Role | May do |
| --- | --- |
| Client | Use connections that others share with them. |
| Host | Also share connections of their own computer. |
| Admin | Also invite and remove people, and end any access in the group. |

## Who sees what

| Who | Sees |
| --- | --- |
| Every member | The email addresses and roles of the others. |
| Hosts and admins | Also the fingerprint of each computer. A host sees every call to their own connections, an admin sees what is shared with whom. |
| The person who uses a connection | The name of the connection, its tools and their answers. Not the address or the password. |
| Our sharing service | Email addresses, groups, roles, names of shared connections and their tool descriptions. Not the calls, the answers or the passwords. |

## End access

Press **Pause** next to the shared connection, or open **Details** and press **Revoke**. Access also ends when its time is over, when either of you signs out, 30 days after either of you signed in, and when the connection or a shared tool changes. Then share it again.
