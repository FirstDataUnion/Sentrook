# Companies that handle your data (version 1.0)

Version 1.0 · 3 December 2026

## **How to read this page**

FIDU ("we") uses the companies below to run Sentrook and our website, accounts and membership. They handle data on our instructions. The privacy policy explains what data goes where and for how long. This page is the list of who.

## **Sentrook: the scan**

| Company | What it does for us | Data involved | Where | How transfers are protected |
| --- | --- | --- | --- | --- |
| Hetzner Online GmbH (Gunzenhausen, Germany) | Hosts the Sentrook scanner and its logs, and the Rookery feedback store | Scan requests as they pass through, and metadata logs kept for up to 60 days, plus up to 7 days in server backups (the scanner does not store scan content). Usage statistics and install profiles (kept 13 months linked to an install ID, then as counts only), name checks (short hash codes, not kept), and checks users choose to send, stripped on their machine first (kept up to 30 days) | Helsinki, Finland (EEA) | The UK treats the EEA as adequate. No further mechanism is needed |
| OpenRouter, Inc. | Passes scans that use the AI model on to the model | Scan content | United States | Data processing agreement with the UK Addendum to the EU standard contractual clauses. Our account is set to zero-data-retention-only routing. See "OpenRouter" below |
| TypeSafe AI, Inc. | Runs the "Jev" model that judges the action. We do not send to TypeSafe directly: it receives scans only from OpenRouter | Scan content, passed on by OpenRouter | United States | TypeSafe's published data processing addendum, with the UK Addendum. See "TypeSafe" below |
| FIDU (Rookery oracle) | Our own service: an entity reputation lookup. It also distributes reputations of harmful domains and hosts, built from users' reports, to all Sentrook users | An entity's kind, value and role: public hosts and domains, and for email recipients only the mail domain, never the full address. No lookup log is kept. Shared reputations are domains and public hosts only, never personal data. An audit record of reputation uploads is kept for 30 days | Hetzner, Helsinki, Finland (EEA) | Not a third party |

Scans beyond the free limit of 300 a day with the AI model for each FIDU account (reset at 00:00 UTC) are checked without the AI model. They go to our scanner only, and nothing is sent to OpenRouter or TypeSafe.

### OpenRouter

- We use a FIDU organisation account set to zero-data-retention-only routing. OpenRouter has announced that it screens all requests for child sexual abuse material and may keep flagged content, so we describe this as no routine retention, not zero.
- Its data processing agreement applies through its terms of service.
- It lists its own sub-processors in its data processing agreement.

### TypeSafe

- We have no direct connection to TypeSafe: scans that use the AI model reach it only through OpenRouter.
- TypeSafe says in its terms that it does not train its models on what we send. It does not state a fixed retention period unless zero data retention applies, and it may keep technical logs, hashes and summary statistics. TypeSafe says these do not include the content.
- Its list of sub-processors is at [trust.typesafe.ai/subprocessors](https://trust.typesafe.ai/subprocessors).

## **FIDU accounts, membership and communications**

| Company | What it does for us | Data involved | Where | How transfers are protected |
| --- | --- | --- | --- | --- |
| Hetzner Online GmbH (Gunzenhausen, Germany) | Hosts our servers: the identity service and the Members Portal database in Helsinki, and our website in Falkenstein | Account data (email, name, display names, profile information, sign-in data) | Helsinki, Finland, and Falkenstein, Germany (both EEA) | The UK treats the EEA as adequate |
| Stripe Payments Europe, Limited (Ireland), with Stripe Payments UK Ltd for regulated UK services | Takes payments for paid memberships. Stripe holds all card details | Payment and billing details | Several countries, including the United States and India ([Stripe's privacy policy](https://stripe.com/gb/privacy)) | Stripe, LLC is certified to the UK Extension of the UK-US data bridge. Otherwise Stripe's data processing agreement and data transfers addendum, with the UK Addendum |
| Sendinblue SAS, trading as Brevo | Sends our emails and keeps our mailing list and contact records | Email address, name, email preferences | Sendinblue SAS (Brevo), Paris, France. Its data processing agreement allows processing outside the EEA by Brevo's affiliates and sub-processors (section 9) | Standard contractual clauses and, for the US, the data privacy framework ([Brevo's DPA](https://www.brevo.com/legal/termsofuse/) section 9). The UK treats the EEA as adequate |
| Xero (UK) Limited | Keeps our accounting records (accounting is done in-house) | Payment and invoice records | Xero says it may process in Australia, New Zealand and the United States | Xero's data processing addendum applies automatically: EU standard contractual clauses with the UK Addendum for restricted transfers. Xero updates its sub-processors page with 30 days' notice. It keeps data for the duration of the agreement and up to 7 years after it ends |
| Proton AG | Hosts our mailboxes (privacy@, hello@, sentrook@) | Messages and requests to us. Messages to sentrook@ are deleted automatically after 30 days, including drafts and backups | Proton AG, Geneva, Switzerland | Switzerland: the UK treats it as adequate. Proton's data processing agreement |
| Notion Labs, Inc. | Holds our internal logs of privacy requests, complaints and breaches, on a page only three people at FIDU can open | The name and contact details of people who make a request or complaint, and the record of how we handled it | United States | EU standard contractual clauses with the UK Addendum, in Notion's data processing agreement |
| GitHub, Inc. | Hosts the Sentrook code and its public issue tracker | Your GitHub username and whatever you post in a public issue | United States | GitHub, Inc. is certified to the UK Extension of the UK-US data bridge |

**Chat Lab.** Conversations pass through our gateway, which never logs or saves request and response bodies, to **OpenRouter, Inc.** (United States), which routes them to the AI model the user chooses; the model's provider depends on that choice. We use the same FIDU organisation account as for Sentrook: zero-data-retention routing is forced on every model call, and your user ID is not sent to OpenRouter. We also use **Google LLC** (United States) only in the following way: Chat Lab stores conversations, encrypted with a key we hold for you, in your own Google Drive, which is your Google account and not ours. Our website does not load Google Fonts.

## **When this list changes**

We keep this page up to date and show the date of the last change at the top. When we add a new company that handles Sentrook scan content, or replace one, we will:

- tell Sentrook users by email or in the plugin at least 30 days before the change takes effect, except when a company the consent names must change urgently for security or availability reasons: then we tell users as soon as possible, and say in the notice that the change was urgent,
- update the terms and the consent, and ask Sentrook users for their consent again before any scan goes through the new company, where the company is one the consent names, and
- update this page.

Last changed: 3 December 2026. Questions: [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org).
