# Privacy policy

Version 1.1 · 11 December 2026

## **1. The short version**

- First International Data Union Ltd ("FIDU", "we") is a UK not-for-profit company. We are the controller of the personal data described here, except where we handle data on an organisation's behalf (section 3).
- We collect only what we need: your account details, payment records if you pay for membership, your email preferences, basic website data and, if you use Sentrook, the actions your AI agent is about to take and the context needed to check them, plus any check you choose to send us because it was wrong. If you turn them on, the Sentrook plugin also sends us daily usage statistics, including counts of how you answer reviews, without message or file content. They are off until you do (section 5).
- We do not sell personal data, and we do not use advertising or tracking cookies or any analytics.
- We keep account data while your account is open and delete it within 30 days after you close it. Section 8 lists every period.
- You can ask to see, correct, delete or move your data, object to how we use it, or complain. Section 9 explains how.

## **2. Who we are and how to contact us**

First International Data Union Ltd is a private company limited by guarantee, company number 16298093. Its registered office is 60a Eynham Road, London, England, W12 0HA.

For anything to do with your personal data, email [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org) or write to First International Data Union at the registered office above. For anything else, email [hello@firstdataunion.org](mailto:hello@firstdataunion.org).

We are registered with the Information Commissioner's Office (ICO) as a data controller (registration number ZC016748).

We have not appointed a data protection officer. Questions about your data go to [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org).

## **3. What this policy covers**

This policy covers our website ([firstdataunion.org](https://firstdataunion.org)), the Members Portal ([identity.firstdataunion.org](https://identity.firstdataunion.org)), our emails, Chat Lab and Sentrook. It does not cover other websites we link to, or AI providers you use directly with your own accounts.

The Sentrook public beta is for individuals running their own agents, in the UK. We do not yet offer Sentrook to organisations. If we do, we will explain here how we handle data on an organisation's behalf.

## **4. What we collect, why, and our legal basis**

This table shows what we collect, why, and the legal basis for it. Where we need data to give you an account or a service and you do not provide it, we may not be able to provide that account or service.

| What we collect | Why we use it | Our legal basis |
| --- | --- | --- |
| **Account details.** Email address, name as given when you registered, display names and profile information you create in the app, your password (stored only as a hash), when you last signed in and how many times, sign-in tokens, and password-reset and email-verification tokens (stored hashed). If you sign in with Google, your Google account's email address. Any API keys you create (stored hashed) and a record of their use. We also hold the Sentrook client IDs and secrets that our identity service issues to each install you connect (the secrets stored hashed), the one-time codes used to connect an install, and your Sentrook terms and consent records. | To create and run your account and give you the services you signed up for. | Contract. |
| **Membership and payments.** Your membership level, any promotional code you used, payment confirmations and amounts, and payment references from Stripe, our payment provider. Card details are held only by Stripe: we never hold them. | To take payment, run your membership and keep the financial records the law requires. | Contract, and legal obligation (accounting and tax records). |
| **Email preferences and contact details,** including when and how you opted in or out. | To send you news and updates if you have asked for them. | Consent, which you can withdraw at any time. |
| **Website and sign-in data.** When you visit our website or the Members Portal, our web servers record each request: your IP address, the time, the page requested (including its query string), the page you came from and your browser's user agent (which shows your browser and operating system). Our sign-in service also keeps an audit record of account actions, and for some requests what you sent, with passwords and other secrets removed. We keep email addresses and tokens out of our service and access logs. | To run the site and sign-in, fix bugs and errors, and keep them secure. | Legitimate interests (running and securing our website and services). |
| **Cookies and similar technologies.** See section 10. | To make the site and sign-in work. | Strictly necessary, so your consent is not needed. |
| **Messages and requests.** What you send to hello@ or privacy@, and any complaint or rights request. | To reply, to deal with your request or complaint, and to keep a record of what we did. | Legitimate interests (answering you), and legal obligation for rights requests and complaints. |
| **Chat Lab.** Your conversations, prompts and contexts. They pass through our gateway, which never logs or saves their content, to OpenRouter, which routes them to the AI model you choose. Every model call is routed with zero data retention, and the gateway does not send OpenRouter your user ID. We use the same OpenRouter account as for Sentrook, limited to zero-data-retention models, so there is no routine retention by OpenRouter or the model provider (section 5 explains why we do not promise absolute zero). Your conversations are stored only in your own space (in your own Google Drive, encrypted with a key we hold for you), never on FIDU's servers. We also hold the connection to your Google Drive (stored encrypted) and, for shared workspaces, members' email addresses and Drive IDs. | To provide Chat Lab. | Contract. |
| **Sentrook.** The actions your AI agent is about to take and the context needed to check them. See section 5. | To check each action and decide whether to allow it, ask you or block it, and to keep Sentrook working and secure. | Your consent for your own data, including any sensitive information about you. You give it when you connect the plugin to your FIDU account, before you use Sentrook: you accept the Sentrook terms, which includes agreeing to us processing your data to run Sentrook as this policy describes, and tick a separate box giving your explicit consent for any sensitive information about you (section 5). Legitimate interests for other people's data in your agent's traffic (section 5, "If you are not a Sentrook user"). |
| **Sentrook usage statistics.** Daily counts of scans and reviews, and of how you answer reviews; a weekly install profile; counts from the setup screen; error and performance counters. No request text, arguments, messages, file contents or names of people. See section 5. | To find where Sentrook asks or blocks wrongly, and to improve it. | Legitimate interests (finding and fixing errors in Sentrook). Off until you turn it on in the plugin; you can turn it off again at any time, free. |
| **Checks you send us.** A check you report as wrong, with names and contact details masked, and tool results and file contents left out, on your machine first. See section 5. | To look into the wrong check, fix it, and turn it into a test case once anything that identifies a person has been removed. | Your consent for your own data, including any sensitive information about you. Legitimate interests for other people's data that remains. |

## **5. Sentrook (public beta)**

### **What Sentrook does**

Sentrook checks each action your AI agent is about to take, such as sending a message, running a command or fetching a web page, and decides whether to allow it, ask you or block it. A plugin on your agent (OpenClaw or Hermes) sends the action and its context to our scanner. The scanner asks an AI model to judge it, and the verdict goes back to the plugin.

Each FIDU account can make 300 scans a day with the AI model. The count resets at 00:00 UTC. Beyond that limit, scans are checked by Sentrook's own rules and reputation checks only, without the AI model, and nothing is sent to OpenRouter or TypeSafe. The plugin tells you once that day when you reach the limit, and `/sentrook status` shows the day's count. If our scanner is running without an AI model key, it makes no model call at all. When a check runs without some of its parts, the plugin tells you: "Ran without some checks, so protection was weaker for this call."

### **What is sent with each check**

- Your request to the agent, the pending action and its arguments, the other actions in the same batch with their arguments, the agent's narration, and the agent's last message to you (up to 2,000 characters) with your short replies to it.
- New tool results and file contents since the last check (by default up to 256 KB each), and by default your last 20 actions with the decisions made on them. You can change both limits.
- Facts about your machine: operating system, home and workspace folder paths, the plugin version and build, and the agent host's version and approval settings. Folder paths can identify you.
- Session, run, routing and agent IDs, hashed with a key kept only on your machine; your agent's role; the turn and step; a signed token carrying state between checks; and technical details such as a request ID, the time and the kind of check. Also what started the action (the kind of trigger, the chat app, and whether the sender is you, someone you trust or someone else, without names or IDs), where the tool comes from (the MCP server and its remote host, the package, or a hashed local command), and any grants and bindings you have set that could apply.
- When your agent saves skills or memory in the background: recent messages with who sent them, the agent's replies and excerpts of tool results. On Hermes, in a group chat, recent messages from other people in the chat, with their display names and any quoted replies, are sent with ordinary checks too.

### **What we remove first, and what we do not**

On your machine, the plugin replaces secrets such as API keys, tokens, passwords, one-time codes, PINs, passport numbers, private keys and webhook addresses with placeholders before anything is sent. It looks in every part of the action, however deeply nested. It finds secrets by recognising patterns, so it can miss a secret in an unusual format. It deliberately keeps recipients, hosts and email addresses, because the scanner needs them to judge an action. Other personal data in your files, chats and emails is sent as it is. So please do not use Sentrook with information you are not allowed to share with the providers listed below.

### **Who handles it**

- FIDU's scanner receives each check, calls the AI model and returns the verdict.
- OpenRouter (OpenRouter, Inc., United States) passes the request to the model. Our account is a FIDU organisation account set to zero-data-retention-only routing, and on its default route the scanner asks for zero data retention and no fallback provider on every request. This means no routine storage of your data: OpenRouter has announced that it screens all requests for child sexual abuse material and may keep flagged content, so we do not promise absolute zero. Its data processing agreement, which includes the UK Addendum, applies through its terms of service.
- TypeSafe (United States) runs the "Jev" model that judges the action. It receives checks only through OpenRouter; we have no direct connection to it. Its published terms say it does not train its models on what we send. It states no fixed retention period unless zero data retention applies, and it may keep technical logs, hashes and summary statistics (which it calls telemetry). TypeSafe says these do not include the content. We use TypeSafe on its published terms.
- The Rookery oracle is our own service, hosted at Hetzner in Helsinki. It looks up the reputation of public hosts and mail domains named in an action. It receives only public hosts and mail domains, with each one's kind and role, never a full email address, and it keeps no log of lookups. It stores only its library of entity reputations, the published releases of that library, and a record of uploads to it. The upload record is kept 30 days, and a deleted record can stay in backups for up to 21 days more.

### **What we keep**

- The scanner does not store scan content. Usage statistics and the checks you choose to send us are kept in a separate store, as "Helping improve Sentrook" below and section 8 describe.
- Our scanner's logs keep metadata only, for up to 60 days, and are then deleted. The scanner's servers are at Hetzner in Helsinki, Finland. The logs record the network your request came from (your IP address with its last part removed), the time, the kind of request and its result, but not your full IP address, your browser details or anything from the check itself. Our servers' automatic backups can hold a log for up to 7 days after it is deleted.
- On your own machine, the plugin's copies of your conversations and its session state are deleted after 7 days. A redacted local traffic log, which holds each check and its verdict with secrets removed and is readable only by your user account, is kept for 30 days.
- The plugin keeps the grants you set with "Always" for 30 days, on your own machine. A grant records what it allows and where, when it was set and when it expires, how you set it, and which check it came from; for an MCP tool it also records the risk and warnings of each check you answered. When a grant expires it is deleted from your machine.

### **Automated decisions**

Sentrook makes automated decisions about your agent's actions. We do not expect allowing or blocking an action to have a legal or similarly significant effect on anyone. If a check cannot be completed, then with the default setting the plugin asks you to review the action, or blocks it if no one is there to answer. Outside a snooze a block cannot be overridden. A snooze lets reviews through and turns most blocks in a chat you attend into an Allow-once prompt. Observe mode stops blocking on checks until you switch back. The scanner can miss a harmful action or wrongly flag a harmless one, so Sentrook reduces risk but cannot guarantee protection.

### **If you are not a Sentrook user**

Your name, email address or messages may appear in a Sentrook user's agent traffic, for example because you wrote to them. We receive this data indirectly, from our users, and have no relationship with you. We use it only to check the action your user's agent is about to take, and keep it only as section 8 describes. Our legal basis is legitimate interests: checking AI agents' actions so that they do not cause harm, which protects our users and the people their agents deal with. This section is our public notice to you. We do not tell people individually: we cannot identify or contact them from data we do not keep, so doing so would be a disproportionate effort (Article 14(5)(e) UK GDPR).

You have the same rights as anyone else (section 9). Email [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org) with enough detail for us to look. Because we do not keep scan content, we may not be able to find your data.

### **Sensitive information**

Files, chats and emails can contain sensitive information, such as health, beliefs or criminal records. We do not ask for it, look for it, or use it for anything except judging the action. The plugin does not filter it out. If it appears in your own data, we rely on your explicit consent, which you give in a separate box when you connect the plugin to your FIDU account, and which you can withdraw at any time (you then stop using Sentrook). We cannot get consent from other people. For sensitive information about others in your agent's traffic, we rely on these safeguards: our scanner does not store it, the plugin removes secrets on your machine before anything is sent, and our terms ask you not to use Sentrook with information about others that you are not allowed to share.

### **Helping improve Sentrook**

**Usage statistics (off until you turn them on).** Nothing is counted, looked up or sent until you run `/sentrook feedback on`. After that, once a day the plugin sends us counts of the checks it ran and the reviews it asked for, and of how you answered them: by the reasons Sentrook gave, the kind of action, your answer and how long you took. It also sends counts from Sentrook's setup screen (what was proposed, applied or discarded) and error and timing counters. Once a week it sends a profile of your installation: the agent host and version, the plugin version, the operating system, the mode, whether the local traffic log is on, which chat apps are connected and which of them you attend, and counts of jobs, grants, bindings and trusted contacts. It names an installed MCP server or skill only if our server says the name is public and widely used (at least 100 installs, downloads or repository stars, or shipped with the agent host). Other public names are counted as "(public)", and all other names as "(custom)". To find out, the plugin sends our server only the first few characters (3 today, never more than 4) of a code made from each name (a hash), never the name. Many public names share each code, so this does not tell us which skills or MCP servers you have, and our server keeps no record of these checks. The plugin keeps the answers on your machine for 7 days. If the check fails, every name is counted as "(custom)". The check runs only while usage statistics are on, at most once a week. None of this includes what you asked your agent, the action's arguments, messages, files, or anyone's name or contact details. Each upload carries a random install identifier so that you can see and delete what was sent. People at FIDU use these statistics to decide changes to Sentrook; Sentrook does not change itself. We do not use them to train or tune AI models. If we later want to use them to train or tune our own models, which we would run ourselves and not offer to others, we will update this policy and tell you before it starts. We never use anything produced by the AI model providers we use to train our own models.

The plugin keeps what it will send in a local outbox and uploads it once a day. You can see what is waiting to be sent (`/sentrook feedback show`), delete it here and on our servers (`/sentrook feedback forget`), or turn it off again (`/sentrook feedback off`). The name check is not part of the upload; `/sentrook feedback show` says if it failed. Leaving usage statistics off, or turning them off again, is free and works the same for every user. Nothing from before you turned them on is sent: turning them on first empties any counts an earlier version of the plugin kept on your machine.

**Checks you send us.** If a check was wrong, you can send it to us, one check at a time; nothing is sent unless you choose to send it. Before it leaves your machine, the plugin masks names and the personal part of email addresses, replaces your home folder and user name in folder paths, leaves out tool results, file contents and messages you received, and removes sentences that look sensitive. Your own request and the agent's replies are kept, apart from those sentences. The plugin shows you exactly what will be sent, so you can remove more. A check you send carries your install identifier and the time and notice version of your consent. A person at FIDU reviews it, deletes anything personal that was missed, and fixes the problem. A check may become a test case for Sentrook, but only after we have removed anything that identifies a person. We do not use checks you send to train AI models; we would ask for your permission first. We delete the check you sent within 30 days.

**Sharing what we learn with other users.** When checks sent from at least five separate installs point to the same harmful web address or host, and a person at FIDU has reviewed it, we may add it to the reputation library that protects all Sentrook users. We share domains and public hosts only, never personal email addresses, and never who reported them.

## **6. Who we share data with**

We do not sell personal data. We use the service providers below to run FIDU. They handle data on our instructions.

| Provider | What it does for us | Data involved | Where |
| --- | --- | --- | --- |
| OpenRouter | Routes Sentrook checks to the AI model, and Chat Lab conversations to the model you choose. | Sentrook scan content (section 5); Chat Lab prompts, conversations and contexts as they pass through. | United States (OpenRouter, Inc.). Its data processing agreement includes the UK Addendum. |
| TypeSafe | Runs the model that judges Sentrook actions. | Sentrook scan content. | United States (TypeSafe AI, Inc.). Its published data processing agreement includes the UK Addendum. |
| Rookery oracle (run by FIDU) | Looks up the reputation of public hosts and mail domains named in an action. | Public hosts and mail domains, with their kind and role (section 5). | Hetzner, Helsinki, Finland (EEA). |
| Rookery feedback store (run by FIDU) | Holds Sentrook usage statistics and the checks users send us, for review and fixing. | Usage counts, install profiles, short hash codes of installed skill and MCP server names (answered and not kept), and stripped checks (section 5). | Hetzner, Helsinki, Finland (EEA). |
| Stripe | Takes payments for paid memberships. | Payment and billing details. Card details are held by Stripe only. | Stripe Payments Europe, Limited (Ireland), with Stripe Payments UK Ltd for regulated UK services. Data may be processed in several countries, including the United States and India ([Stripe's privacy policy](https://stripe.com/gb/privacy)). Stripe, LLC is certified to the UK Extension of the UK-US data bridge; otherwise its data processing agreement includes the UK Addendum. |
| Brevo | Sends our emails and holds our mailing list and contact records. | Email address, name and email preferences. | Sendinblue SAS, trading as Brevo, Paris, France. Its [data processing agreement](https://www.brevo.com/legal/termsofuse/) allows processing outside the EEA by its affiliates and sub-processors under standard contractual clauses and, for the US, the data privacy framework. |
| Hetzner | Runs our servers and their backups: the identity service, the Members Portal database and the Sentrook scanner in Helsinki, and our website in Falkenstein. | Account data, website logs and Sentrook logs. | Hetzner Online GmbH. Helsinki, Finland, and Falkenstein, Germany (both EEA). |
| Xero | Keeps our accounting records (our accounting is done in-house). | Payment and invoice records. | Xero (UK) Limited. Xero says it may process in Australia, New Zealand and the United States. Its data processing addendum applies automatically and uses the EU standard contractual clauses with the UK Addendum. |
| Proton | Hosts our mailboxes (privacy@, hello@, sentrook@). | What you send to us. | Proton AG, Geneva, Switzerland. Switzerland is a country the UK treats as adequate. |
| Notion | Holds our internal logs of rights requests, complaints and breaches, on a page only three people at FIDU can open. | The name and contact details of people who make a request or complaint, and the record of how we handled it. | United States (Notion Labs, Inc.). Its data processing agreement includes the EU standard contractual clauses with the UK Addendum. |
| Google | Chat Lab: encrypted storage in your own Google Drive, which is your Google account and not ours. | Chat Lab: encrypted conversations, not readable by Google. | Google LLC. Wherever your Google account keeps your Drive. Google acts for you here, not for us. |

Other Sentrook users receive reputation data about harmful domains and hosts (section 5). This never includes personal data about you.

We may also share data where the law requires it, to protect people's safety or rights, or with our professional advisers under a duty of confidentiality.

## **7. Transfers outside the UK**

We are based in the UK. Hetzner (Helsinki, Finland, and Falkenstein, Germany) is in the European Economic Area, which the UK treats as adequate. OpenRouter and TypeSafe process data in the United States. Neither is certified to the UK-US data bridge, so we rely on the UK Addendum to the EU standard contractual clauses in each provider's data processing agreement, and we have carried out a transfer risk assessment. Notion, which holds our internal request and complaint logs, processes data in the United States under the UK Addendum to the EU standard contractual clauses in its data processing agreement. Stripe is certified to the UK-US data bridge; Brevo and Xero rely on standard contractual clauses (Xero with the UK Addendum) for any transfers outside the EEA or UK. Proton, which hosts our mailboxes, is in Switzerland, which the UK treats as adequate.

## **8. How long we keep your data**

We keep personal data only for as long as we need it for the reasons we collected it. These are our standard periods.

| Data | How long we keep it | What happens next |
| --- | --- | --- |
| Account data (email, name, display names, profile information) | While your account is open. Deleted within 30 days after you close it. | Our servers' automatic daily backups keep it for up to 7 more days, used only to restore service, and are then overwritten. |
| Inactive accounts | We do not automatically delete inactive accounts. If we start to, we will warn you by email first and update this policy. | Not applicable. |
| Payment and membership records | 6 years from the end of the financial year they relate to, because the law requires us to keep accounting and tax records. If your account is deleted after you have paid us, a minimal archive is kept: your former account identifier, a snapshot of your subscription, membership changes and payment events, but not your name. It is kept for 6 years from the end of the financial year (31 March) of your last payment. | Deleted or anonymised. Your card details are held by Stripe, not by us. |
| Marketing contact details | Until you unsubscribe or close your account. | If you unsubscribe, Brevo keeps only your email address, on a suppression list, so that we do not email you again. |
| Website and sign-in logs, including IP addresses | Up to 60 days, even if you have closed your account. | Deleted. Our servers' backups can hold them for up to 7 days more. |
| Members Portal audit records and API usage records | Audit records: 30 days in our database and no more than 60 days in all. API usage records: 60 days. | Deleted. |
| Messages and requests to us | 24 months after our last reply, or longer if needed for a complaint or legal claim. | Deleted. |
| Sentrook scan content on our systems | We do not store it. What OpenRouter and TypeSafe keep is described in section 5. | Not applicable. |
| Sentrook log metadata | Up to 60 days. The logs record the network a request came from (the IP address with its last part removed), not the full IP address or browser details. | Deleted automatically. Our servers' backups can hold them for up to 7 days more. |
| Sentrook data on your own machine | Copies of your conversations and session state: 7 days. Redacted local traffic log: 30 days. Name-check answers: 7 days. | Deleted on your machine. |
| Sentrook "Always" grants on your own machine | 30 days. | Deleted on your machine when they expire. |
| Sentrook terms and consent records | While your account is open and for 6 years after it closes. A consent you withdraw is kept for 6 years after you withdraw it. We keep only the minimum: your account identifier, the version you accepted, whether you gave, declined or withdrew consent and where, and the times. | Deleted. |
| Rookery oracle (lookups, library, published releases and upload audit) | Lookups are not kept, because the oracle keeps no lookup log. The upload audit is kept 30 days, and backups can hold a deleted row for up to 21 days more. The library and its published releases are kept while the oracle uses them, with a yearly review that removes stale entries. | Deleted. |
| Sentrook usage statistics | 13 months linked to your install's identifier. Deleted earlier if you run `/sentrook feedback forget`. | Kept only as counts that no longer relate to any install. |
| Sentrook name checks (short hash codes of installed skill and MCP server names) | Not kept: our server answers and keeps no record. Our web server log records only the network, time, address called and result, as for other Sentrook requests. | Not applicable. |
| Checks you send us | 30 days at most in our review queue. | Deleted. A test case made from it keeps nothing that identifies a person. |
| Reputation library entries built from users' reports | While the library uses them. Domains and public hosts only. | Removed from the library. |

We may keep something for longer where the law requires it, or to deal with a legal claim or a security incident. If so, we keep only what is needed and delete it when it no longer is.

## **9. Your rights**

You have the right to:

- see the personal data we hold about you (access);
- have wrong or incomplete data corrected;
- ask us to delete your data (erasure);
- ask us to restrict how we use it;
- object to our use of it, where we rely on legitimate interests;
- receive your data in a portable format, or have it sent to someone else, where we use it under a contract or with your consent;
- withdraw your consent at any time, for example by unsubscribing; and
- ask for a person to review an automated decision that has a legal or similarly significant effect on you.

Sentrook usage statistics are off unless you turn them on. You can object at any time by turning them off again in the plugin (`/sentrook feedback off`), which is free, and you can delete what we hold for your install with `/sentrook feedback forget`.

To use any of these, email [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org) or write to the address in section 2. We reply within one month. We can extend this by up to two further months for complex requests, and will tell you why. If we need more information from you to answer, the time limit pauses until you send it. We do not normally charge, and we may ask you to prove who you are. Some rights apply only in certain circumstances.

### **Complaints**

If you are unhappy with how we have handled your data, tell us at [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org). We will acknowledge your complaint within 30 days, look into it, and tell you the outcome. You can also complain to the Information Commissioner's Office (ICO) at [ico.org.uk/make-a-complaint](https://ico.org.uk/make-a-complaint) or on 0303 123 1113.

## **10. Cookies and similar technologies**

Cookies are small text files that a website places on your device. Similar technologies, such as your browser's local storage, do the same job.

We use only what is strictly necessary to run the site and sign you in. Our website sets no cookies. When you sign up or sign in, your sign-in tokens are kept in your browser's local storage, not in cookies. The Members Portal sets one cookie, `promo_code`, which lasts an hour, to remember a promotional code you used. The law (the Privacy and Electronic Communications Regulations, as amended by the Data (Use and Access) Act 2025) does not require your consent for these.

We do not use cookies for analytics, advertising, social media tracking or behavioural targeting. Our pages load nothing from other websites, except a video, which loads from YouTube's privacy-enhanced service only when you click to play it. We do not run any analytics.

You can clear cookies and local storage in your browser settings. Clearing local storage signs you out. Your browser's help pages explain how:

- **Chrome:** [Manage cookies](https://support.google.com/chrome/answer/95647)
- **Firefox:** [Manage cookies](https://support.mozilla.org/en-US/kb/cookies-information-websites-store-on-your-computer)
- **Safari:** [Manage cookies](https://support.apple.com/en-gb/HT201265)
- **Edge:** [Manage cookies](https://support.microsoft.com/en-us/help/4027947/microsoft-edge-delete-cookies)
- **DuckDuckGo (app and extension):** [Web tracking protection](https://help.duckduckgo.com/duckduckgo-help-pages/privacy/web-tracking-protection/)
- **Brave:** [Cookie settings](https://support.brave.com/hc/en-us/articles/360022806212-How-Do-I-Change-Cookie-Settings-)
- **Tor Browser:** [About cookies](https://support.torproject.org/tbb/tbb-1/)
- **Vivaldi:** [Cookie settings](https://help.vivaldi.com/desktop/privacy/cookies/)

## **11. Emails from us**

If you have asked for them, we send news and updates about our work and products. The box to receive them is unticked when you sign up, and we send them only if you tick it. We rely on your consent, and you can withdraw it at any time: change your preferences in the Members Portal ([identity.firstdataunion.org](https://identity.firstdataunion.org)), use the unsubscribe link in any email, or email [hello@firstdataunion.org](mailto:hello@firstdataunion.org). When you unsubscribe, your address goes on Brevo's suppression list so that we do not email you again.

We use Brevo to send these emails and to keep our mailing list and contact records. We send general FIDU updates from one list. If we later start sending Sentrook-specific emails we will tell you first. We do not pass your details to other organisations to market to you.

Where we need to, we also send service emails, such as account or security notices. These are not marketing, and we send them whether or not you have opted in to news.

## **12. Keeping your data secure**

We protect data in transit with HTTPS and TLS. Sign-in tokens are kept in your browser's local storage. Passwords, API keys, Sentrook client secrets, and password-reset and email-verification tokens are stored hashed. Our account database is kept on an encrypted volume (LUKS). For Sentrook, secrets are removed on your machine before anything is sent, session and other IDs are hashed with a key kept only on your machine, and session state is carried in a signed token. Production secrets are kept in a self-hosted secrets manager on our own servers. Access to our systems is limited to named FIDU staff. We have a written breach response procedure and automatic alerts for signs of a breach.

If a breach puts your rights and freedoms at risk, we will tell you and the ICO as the law requires.

## **13. Children**

Our services are for people aged 18 or over, and we do not knowingly collect children's data.

## **14. Changes to this policy**

We may update this policy, for example when the law or our services change. We will show significant changes on our site and email members. This is version 1.0, dated 3 December 2026.
