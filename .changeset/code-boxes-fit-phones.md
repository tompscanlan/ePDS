---
'ePDS': patch
---

The boxes for the emailed code now fit on a phone.

**Affects:** End users, Client app developers

**End users:** on a phone, the row of boxes for the code ran past both sides of the screen, and the first
box was partly cut off. The boxes are now narrower there, and all of them are on the screen.

**Client app developers:** at 540px and narrower the sign-in page now has less space beside the card, a
smaller gap in `.otp-boxes`, and `.otp-box` inputs that can shrink. Rules for these in your
`branding.css` still win. If you made the boxes narrower yourself, you no longer need to.
