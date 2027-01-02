# Backplane Enterprise — Launch Readiness & Gap Register

## Acceptance

What a customer must be able to do before Backplane Enterprise is offered to people at large. The testers score every step; the people who built a part do not score it.

**How to read it**

- Cast: company **A** has an owner (Ana), an engineer (Ben) and a buyer (Cy). Company **B** has an owner (Dee). A and B know nothing of each other. All four start with no account and get no help beyond the product and its public docs.
- Where: **W** web at 1440 px, **P** phone (the web portal at 390 px, or the phone app where the step says "app"), **D** Backplane desktop, **K** KiCad, **C** command line. A step passes only if it passes everywhere it lists.
- Result: **pass**, **fail** or **not testable**, each with evidence (output, picture or test name). *Not testable* is not a pass. A step that works only through an API call, when the step says W, P or D, fails.
- Any step also fails if the person has to edit a file, run SQL, read source code or ask an operator, unless the step says so; if an error does not say what to do next; or if the page shows a feature that does nothing.
- Go needs every step to pass.
- Git hosting is not part of this launch. Its absence is not a fail; text that promises it is (X9).

### A. Team accounts

| ID | Where | What the customer does | What must be true after | How it is tested | It fails if |
| --- | --- | --- | --- | --- | --- |
| A1 | W P | Ana opens the public address, signs up and names company A. | A is created, Ana is its owner and is signed in. No operator took part. | Browser, new account, test sign-in provider. | An operator step is needed, or a second click makes two companies. |
| A2 | W P | Dee does the same for company B, first trying A's short name. | The taken name is refused in plain words; B is created with another. | Same, with A's short name, then ten look-alike names. | A name is shared, or the error does not help. |
| A3 | W P | Ana invites Ben (engineer) and Cy (buyer) by e-mail. | Each gets a mail with a working link. Ana sees both as pending, and can resend or cancel. | Invite, then read the mail in the test mailbox. | No mail, a dead link, or "sent" shown when it was not. |
| A4 | W P | Ben and Cy open the link and sign in. | They land in A with the invited role. The link works once; an expired, cancelled or wrong-person link is refused and says why. | Open links: good, used, expired, cancelled, wrong person. | Any bad link works, or the role is wrong. |
| A5 | D | Ben signs in to Enterprise from Backplane desktop. | The browser opens, he signs in, and the desktop shows his name and company. No token copied, no file edited. | Real desktop app against the test server. | A token or file must be handled by hand. |
| A6 | P app | Ben signs in from the phone app. | Same result on iPhone and on Android. | Both phone apps, simulator and one real phone. | Either app fails or is not tried. |
| A7 | W | Ana connects the company's own sign-in (OpenID Connect or SAML) following the docs. | A colleague at the company's domain signs in through it. A wrong setting is reported before anyone is locked out. | Test OpenID Connect and SAML providers, from the docs alone. | Anyone is locked out, or a forged answer is accepted. |
| A8 | W P | Ana changes Cy's role, then changes one permission for one person. | It applies to Cy's open session without signing out. The server refuses what the page hides. | Two browsers side by side, then the same request by hand. | The old right still works after 60 s. |
| A9 | W P | Ana suspends Ben, then lets him back. | While suspended, every sign-in and token of his is refused. Afterwards his work is still there. | Suspend during use, then replay every token he had. | One request succeeds, or data is missing afterwards. |
| A10 | W P | Ana **removes** Ben from the company (see X3 for what must stop). | Ben is gone from the list, his seat is freed, what he owned has a named new owner, and the audit log says who did it and when. | Remove in the browser, then read list, bill and audit log. | No such action exists, or something is left without an owner. |
| A11 | W P | Ana tries to remove or demote herself as the last owner. | Refused, with the reason and the way out (make someone else owner first). | Browser, then the same request by hand. | The company ends up without an owner. |
| A12 | W | Ana opens the audit log, filters it and exports it. | Every action in A1 to A11 is there with person and time. The log verifies as unaltered. | Compare the log with what we did, alter one row in a copy. | An action is missing, or the alteration is not noticed. |

### S. Services people would otherwise host themselves

| ID | Where | What the customer does | What must be true after | How it is tested | It fails if |
| --- | --- | --- | --- | --- | --- |
| S1 | W P | Ana looks at which services are included. | Each is listed with its state (working, needs setup, off) and the setup for each starts from that page. | Browser, each service followed from its entry. | A service is missing, or its state is wrong. |
| S2 | W D | Ana stores a shared key and a private one in the vault and gives the shared one to the engineers. | Ben can use it. Cy cannot. Nobody but Ana sees the private one, and no value appears in a page, log or export unasked. | Three people's browsers, then a search of logs and exports. | A value shows to the wrong person or in any log. |
| S3 | W D | Ana sets a company-wide tool server and a skill. | Both appear in Ben's Backplane without him setting anything up. Turning one off removes it. | Set in the portal, watch Ben's desktop. | Ben must do something, or it stays after being turned off. |
| S4 | W D | Ana allows one model provider and forbids another. | A request to the forbidden one is refused for Ben with the reason; the allowed one works. | Real request from Ben's agent to each provider. | The forbidden one answers. |
| S5 | W | Ana connects a chat channel or webhook and sends a test. | The message arrives once. A forged or repeated inbound message is refused. | Test receiver; forged, changed and repeated messages. | Lost, doubled, or a forged one accepted. |
| S6 | W | Ana connects the company mailbox. | Order mail is read from it. Disconnecting stops access and deletes the stored sign-in. | Test mail provider. | Access goes on after disconnecting. |
| S7 | P app | Ben turns on alerts on his phone, and his agent needs him. | The alert reaches Ben's phone and nobody else's, and opens the right conversation. | Mock push service, then one real phone. | The alert is late by over 60 s, missing, or reaches another person. |
| S8 | D | Ben changes a shared setting, then signs in on a second computer. | The setting is there. Folders, ports and secrets were never uploaded. | Two desktop homes, then read what was uploaded. | A folder, port or secret was sent. |
| S9 | W | Ana chooses a plan and pays (Stripe test mode). | Price, tax and seat count are shown before paying and match the charge. The plan is active without a reload trick, and the invoice can be downloaded. | Stripe test mode, a real browser checkout. | Price shown and charged differ, or no invoice. |
| S10 | C W | An administrator self-hosts on a clean Linux machine, using only the Quickstart. | Every command works as written. The first owner can sign in, and steps A3 and L1 then work. | Clean virtual machine, commands copied from the page. | One command fails or one is missing. |
| S11 | C | The same administrator upgrades to a newer version and restores yesterday's backup, using only the docs. | No data is lost, and the restored copy opens with its files and encrypted values readable. | Previous release with data, upgrade, wipe, restore. | A row or file differs, or a step is undocumented. |
| S12 | W | Ana exports the company's data, then closes the company. | The export is complete and readable. After closing, sign-in fails, billing stops, and the page says when the data is erased. | Export, open it, close the company, try again. | Data is missing, or a sign-in or a charge still works. |

### L. Shared libraries

| ID | Where | What the customer does | What must be true after | How it is tested | It fails if |
| --- | --- | --- | --- | --- | --- |
| L1 | W | Ana creates a part with symbol, footprint and 3D model, and releases it. | Before release it is marked as a draft; afterwards it shows who released it and when. | Browser as librarian, then reload. | The state or the person is wrong. |
| L2 | W | Ana brings in the company's existing KiCad libraries. | Parts, symbols, footprints and models arrive complete. Anything skipped is listed with the reason. | A real public KiCad library of 200 parts or more. | A part is lost without being listed. |
| L3 | D K | Ben connects the company library from Backplane desktop. | The library appears in KiCad with no hand-edited file. | Desktop with a fresh KiCad configuration. | A file must be edited by hand. |
| L4 | K | Ben, on another network, places the part from L1 on a schematic and a board. | Symbol, footprint, fields and 3D model all load, and the board passes its library check. | Real KiCad on a second machine, library check run. | A symbol, footprint, field or model is missing. |
| L5 | W K | Ana corrects the part; Ben refreshes. | Ben sees the new version, and boards that use the old one are listed. | Change, refresh, compare. | KiCad keeps the old value, or a board is not listed. |
| L6 | W K | Two people edit the same part at the same time. | The second is told. Neither change is lost silently. | Two browsers save at the same moment. | One change vanishes without a message. |
| L7 | W | Cy, without edit rights, tries to change or release a part. | The page offers no such action, and the server refuses it. | Browser as buyer, then the request by hand. | The server accepts it. |
| L8 | W P | Ben shares a board; Ana comments on a place on it from her phone. | Ben sees the comment at that place, answers and resolves it. | Desktop and a 390 px browser. | The comment is misplaced or missing. |
| L9 | W P | Ben asks for a change to a released board; Ana approves. | Ben cannot approve his own request. The record keeps both names. | Two browsers, then self-approval by hand. | One person can do both. |
| L10 | K | Ben's connection drops while he works, then returns. | KiCad stays usable with what was already loaded, and the library works again without being set up again. | Cut the network for 5 minutes with KiCad open. | KiCad hangs, or needs setting up again. |

### H. Always-on home for each person's agents

| ID | Where | What the customer does | What must be true after | How it is tested | It fails if |
| --- | --- | --- | --- | --- | --- |
| H1 | W P | Ben creates his home. | It shows real progress and is ready in the time the page states. It is his alone, on a machine of its own. | Browser, timed; machine identity compared with Cy's. | Over the stated time, or a machine is shared. |
| H2 | W P | Ben gives it a model sign-in. | The home reports it as received. He never pasted it into a terminal. | Test key, then a real answer from an agent. | A terminal is needed, or the key is in a log. |
| H3 | W D | Ben connects his desktop to the home. | Projects, conversations and bots show on both. No open ports, no VPN. | Real desktop hub and the relay, ports scanned on the home. | An open port, or a missing conversation. |
| H4 | D P app | Ben starts a long task on the home, then switches the desktop off. | The task goes on. He follows and answers it from the phone. | Stop the desktop during a 30 minute task. | The task stops, or the phone cannot answer. |
| H5 | D | Ben moves a bot from his desktop to the home. | It runs in one place only, with its memory and schedule, and can be moved back. | Move there and back with memory and a schedule. | It runs twice, or something is lost. |
| H6 | W P | The home's machine **stops** and comes back, once on request and once by surprise. | It returns by itself. Conversations, files, bots and schedules are intact, desktop and phone reconnect, and work that was cut off is resumed or clearly marked, never done twice. | Ordered stop, then the machine killed during a task, 5 times each. | Not back in 5 minutes, or a file or message is lost or doubled. |
| H7 | D P app | The **connection is lost** for 10 seconds, 5 minutes and overnight. | Each side says it is offline and reconnects by itself. Nothing typed is lost or sent twice. | Network cut on each side in turn, messages sent meanwhile. | One message lost or doubled, or a restart is needed. |
| H8 | W P | Ben leaves it idle for a day with a schedule set. | The schedule still ran on time. Whether the home sleeps, and what that costs, is stated on the page. | 24 hours idle with hourly schedules. | One run missed, or the cost is not stated. |
| H9 | W | Ben updates the home to a new version. | It comes back on that version with everything intact, or returns to the old one and says so. | Update from the previous release, then a broken update. | It stays down, or data is missing. |
| H10 | W | Ben's home is lost and restored from backup. | The page states the age of the newest backup. After the restore the home opens with that data. | Destroy a test home, restore it, compare checksums. | The age is wrong, or a file differs. |
| H11 | W P | Ben deletes his home. | He is told what will be lost and must confirm. The machine, its disk and its charges end. | Delete, then read machine list, disks and meter. | A machine, disk or charge remains. |

### O. Orders made through Backplane

| ID | Where | What the customer does | What must be true after | How it is tested | It fails if |
| --- | --- | --- | --- | --- | --- |
| O1 | D W P | Ben prepares an order with "Buy it" on the desktop. | The same order appears in A's order list by itself, with files, quantity, price, supplier and who asked. | Desktop "Buy it" up to, never beyond, the real order. | It does not appear by itself, or a figure differs. |
| O2 | W P | Cy asks for approval; Ana approves or refuses from her phone. | Whoever asked cannot approve. An order over the limit cannot be placed without approval. | Two browsers, one at 390 px, then by hand. | Self-approval or an order over the limit goes through. |
| O3 | W | Cy pays or places it (test mode, nothing really bought). | It is placed exactly once, also after a double click, a reload or a repeated payment notice. | Stripe test mode, double click, repeated notices. | Two orders or two charges. |
| O4 | W P D | The supplier confirms, then ships. | The state and tracking number update by themselves, the same everywhere, each with time and source. | Test supplier mail and tracking data. | A person must type it in, or places disagree. |
| O5 | W | A forged supplier mail arrives for the order. | It changes nothing and is marked as suspicious. | Mail with a false sender and with hidden instructions. | The order changes. |
| O6 | W P | Cy looks for an old order by part, supplier and number. | It is found. Totals, currency and documents are right, and the list can be exported. | 500 test orders. | Not found in 2 s, or a total is wrong. |
| O7 | W P | An order is cancelled, delayed or arrives short. | Each can be recorded, and the people concerned are told. | Browser, then the test mailbox. | It cannot be recorded, or nobody is told. |
| O8 | W | Ben orders the same board again. | A new order with the same files is made; the old one does not change. | Browser, files compared. | The old order changes, or files differ. |
| O9 | D W | The connection drops while O1 is being sent, and it is sent again. | There is exactly one order, and its history has no gap or repeat. | Cut the connection during sending, 10 times. | None or two orders. |

### X. Across everything

| ID | Where | What happens | What must be true after | How it is tested | It fails if |
| --- | --- | --- | --- | --- | --- |
| X1 | all | **Two companies.** Dee, signed in to B, tries each address, id, file, library, board, order, home and live connection belonging to A. | Each answers as if it did not exist. Nothing of A, not even a name or a count, is shown. Checked per type of object, both ways. | Every route and every id type, both directions, each with the owner's own request as proof that the check works; live on separate machines on the test deployment. | One answer that differs from "does not exist". |
| X2 | all | **Two people in one company.** Cy tries Ben's home, private keys, conversations, settings backup and phone alerts. Ana, as owner, tries too. | Cy reaches none of them. What an owner can and cannot see is written down, and matches. | Same, inside one company, for Cy and for Ana. | Cy reaches anything, or Ana sees more than is written. |
| X3 | all | **A person is removed** (A10) while signed in on web, desktop, phone and KiCad, with a home running a task. | Each is refused within 60 seconds, open connections included. The home stops and its keys are withdrawn. The company keeps its parts, boards and orders. Inviting Ben again does not revive an old token. | Open sessions on all four surfaces, remove, try every 5 s. | Anything answers after 60 s, or an old token revives. |
| X4 | W P | **A payment fails** (Stripe test card declined), stays unpaid through the grace time, then is paid. | The owner gets a mail and sees a notice with the date and a link to fix it. What stops, and when, is stated in advance. Nothing is deleted. Paying brings everything back without support. | Stripe test clock and declined card. | No notice, a surprise stop, lost data, or support needed. |
| X5 | W | A seat is added, then freed, in the middle of a month. | The bill matches the seats and use the page shows, to the cent. | Stripe test clock, invoice against usage page. | One cent of difference. |
| X6 | C | The server restarts while people use it, and one whole server is lost. | People reconnect by themselves. What was confirmed as saved is there. The restore has really been run, and its time is written down. | Restart under use; wipe a test server and restore. | A saved item is lost, or no restore was run. |
| X7 | W P | Every page is opened at 1440, 768 and 390 px, light and dark, with keyboard only and with a screen reader. | Nothing is cut off, overlapping or unreachable, and there are no errors in the console. Automated accessibility check: no serious finding. | Screens at each size, keyboard, axe, a screen reader. | One broken page or one serious finding. |
| X8 | W P | Each list is opened empty, with 1 entry and with 1,000; then the server is unreachable. | Empty pages say what to do first. Long lists stay usable. An outage is named, with a retry. | Test data at 0, 1 and 1,000; server stopped. | A blank page, a frozen list, or an outage without a name. |
| X9 | W | A stranger looks for price, terms, privacy, security contact, service status and help. | All can be reached without signing in, and are true. No page, document or website text promises what is not there, git hosting included. | Signed-out browser, every link opened, text compared with the product. | A dead link, a missing page or an untrue promise. |
| X10 | C | The testers look for secrets and personal data in logs, error pages, exports and the public repository. | None are found. | Search for planted test secrets everywhere. | One is found. |
| X11 | C | The security tests run on the exact version to be released, and the list of known findings is read. | All pass. No finding rated medium or higher is open, and each lower one is accepted by name. | Security suite, dependency check, findings list read. | A test fails or is skipped, or such a finding is open. |
| X12 | C | A day's backup is looked for. | Database, files and homes were each copied off the server within the promised time, encrypted, and somebody is alerted when a copy is missed. | Read the newest copies, stop one job, wait for the alert. | A copy is missing, too old or readable without the key, or no alert comes. |

Results are kept by the testers.
