---
'ePDS': patch
---

The sign-in page now has a quiet "Back to <app>" link, so a person who came from an app and changed their mind can return to it.

**Affects:** End users

**End users:** under the email form (and on the page where you enter the code), a small link reads "Back to <app name>" and takes you to the app's home page. It is a plain link, not a cancel: the app is not told that sign-in was declined, and the pending request simply lapses, as if you had closed the tab. The name and address come from the app's published details (`client_name`, `client_uri`, else the app's own address); when the app cannot be identified there is no link.
