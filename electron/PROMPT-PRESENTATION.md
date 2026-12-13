# Reviewing a permission popup

Check the application, account, connection direction, protocol and both
endpoints. A group can contain several pending requests. Once acts on
the selected request represented by the card. The next request can look
identical. An explicitly paired local request identifies both sides.

| Choice | Effect |
| --- | --- |
| **This connection only** and **Allow once** or **Deny once** | Answer the current request. Another connection can prompt again. |
| A temporary duration | Use the temporary action for the verified running process in this direction. The displayed duration can extend beyond this connection. |
| **Allow always** or **Deny always** | Save the reviewed rule. Check which fields it keeps and when it expires. |
| **Decide later** | Leave the request unanswered. Its deadline continues. |

Only available choices appear or become enabled. A reported Wine connection
can have [different consent choices](../docs/WINE.md). A new rule may settle
other matching requests. A result for an [ended request](REMEMBER-REVALIDATION.md)
can only affect future traffic.

**Settings → Permission popup scale** applies when the next popup opens.
Native Wayland placement depends on compositor support. Without the KWin
placement integration, use the notification when available or open
**Pending requests** directly. A hidden popup or dismissed notification
does not grant access.
