# Terms of service

Version 1.1 · 11 December 2026

## **1. Who we are and what these terms cover**

These terms are between you and First International Data Union Ltd ("FIDU", "we"), a private company limited by guarantee, company number 16298093, registered office 60a Eynham Road, London, England, W12 0HA. You can reach us at [hello@firstdataunion.org](mailto:hello@firstdataunion.org), and about your personal data at [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org).

They cover the hosted Sentrook service, which checks the actions your AI agent is about to take, and the Sentrook plugins for OpenClaw and Hermes when they use that service ("Sentrook"). The Sentrook code is open source under the MIT licence, and that licence covers the code. These terms cover the service we run.

Sentrook is a beta. Please read these terms and our [privacy policy](https://firstdataunion.org/sentrook/privacy/) before you accept.

## **2. Who can use Sentrook**

- You must be 18 or over.
- Sentrook is for people in the United Kingdom. We do not check where you are, but we do not offer it elsewhere and cannot promise that it complies with the law of other countries.
- Sentrook is for your own agents and your own use. If you use it on an agent that belongs to your employer or anyone else, you must have their permission. We do not offer business accounts or data processing agreements yet.
- You need a FIDU account.

## **3. Accepting these terms**

You accept these terms when you connect the plugin to your FIDU account and select "I accept". By accepting, you also agree to us processing your data to run Sentrook as our privacy policy describes. We record which version you accepted and when. If we change the terms (section 12) we ask you again.

On the same screen we ask separately, with an unticked box, whether you give your explicit consent for us to process any sensitive information of your own that appears in your agent's traffic. You can say no, but then you cannot use Sentrook. You can withdraw consent at any time in your FIDU account settings (Sentrook), or by contacting us. If you withdraw, Sentrook stops working for your agent until you connect again.

The consent names the companies that handle your data for Sentrook. If any of them changes, we update these terms and the consent and ask you again before any scan goes through the new company (section 12).

## **4. What Sentrook does, and what it does not**

Sentrook checks each action your agent is about to take, such as sending a message, running a command or fetching a page, and decides whether to allow it, ask you or block it.

- **No guarantee.** Sentrook reduces risk. It can miss a harmful action and it can flag a harmless one. We do not promise that it will detect anything, that it will be available at any time, or that it will work with every version of your agent.
- **Scan errors.** With the default setting, if a check fails the plugin asks you to review the action, or blocks it when nobody is there to answer. It does not block everything. You can change this setting.
- **You stay responsible.** You are responsible for what your agent does, for the review decisions you make, and for the settings you choose, such as observe or enforce mode and any grants you give.
- **Detection is best effort.** Removing secrets from what is sent is also best effort (section 5).

## **5. Your data**

Our [privacy policy](https://firstdataunion.org/sentrook/privacy/) explains what Sentrook sends, who handles it, and how long we keep it. In short: the plugin removes secrets such as API keys and passwords before sending, but it keeps recipients, hosts and email addresses, and it sends other personal data in your files, chats and emails as it is. Your data goes to our scanner, and (for scans that use the AI model) on to OpenRouter and TypeSafe. See the policy for details.

You agree that:

- you will only use Sentrook with information you are allowed to share with FIDU and the providers named in the policy, and
- you will not use it with sensitive information about other people (such as their health, beliefs or criminal records), and
- you will only send us a check (section 9) if you are allowed to share what it contains, and you will review it before sending.

The companies that handle your data are listed on our "Companies that handle your data" page, at [https://firstdataunion.org/sentrook/subprocessors/](https://firstdataunion.org/sentrook/subprocessors/).

## **6. Free use, limits and paid membership**

Sentrook is free during the beta. We may set limits on how much you can use it, and we may change them.

- Free use has a limit: up to 300 scans a day with our AI model for each FIDU account, reset at 00:00 UTC. After the limit, scans continue for the rest of the day without the AI model, using our rules and reputation checks only, and nothing from them is sent to OpenRouter or TypeSafe. Protection without the AI model is weaker. The plugin tells you once that day when the limit applies, and `/sentrook status` shows the day's count.
- Any paid FIDU membership tier removes that limit. Membership is described at [https://firstdataunion.org/#fidu-membership](https://firstdataunion.org/#fidu-membership).
- We will publish the current limits in the plugin and on the [Sentrook page of our website](https://firstdataunion.org/sentrook/), and we will give you 30 days' notice before we change them in a way that makes Sentrook materially worse for you.
- We may introduce charges for Sentrook in future. We will tell you first, and you will not be charged unless you agree.

Usage statistics (section 9) are off until you turn them on, and leaving them off or turning them off again is free for everyone.

## **7. Rules of use**

You must not:

- use Sentrook to break the law, infringe others' rights, or send content that is illegal, including sexual content involving children;
- use Sentrook to send spam or unsolicited messages, or to mislead anyone about whether content was written by AI;
- attack, probe, scrape or try to get around the security or limits of Sentrook, or try to manipulate its judgement on purpose (for example by testing prompt injection against the service) without our permission;
- reverse engineer the service in a way the open-source licence does not allow, or use its results to build a competing hosted service or to train a model to imitate it;
- let anyone else use your account or credentials.

Sending the content Sentrook is meant to judge, including commands or pages that may be malicious, is the intended use and is not a breach.

If you are a security researcher and find a weakness, please follow the security policy in the Sentrook repository ([SECURITY.md](https://github.com/FirstDataUnion/Sentrook/blob/main/SECURITY.md)).

## **8. Limits, suspension and ending**

- We may rate-limit your use if it puts the service at risk or exceeds the limits in section 6.
- We may suspend your access, with notice where we can, if you break these terms. We may suspend it immediately where we have to protect the service, other users or a provider relationship.
- You can stop using Sentrook, close your account or uninstall the plugin at any time. We will delete your account data as the privacy policy says.
- We may end or change the beta, or Sentrook itself, and we will give you reasonable notice where we can.

## **9. Beta, reports and feedback**

Sentrook is a beta, and things will change and sometimes break. If you send us a report that a check was wrong, we use it to look into the problem and fix it, as the privacy policy says. If you turn them on in the plugin, it sends us daily usage statistics, including counts of how you answer reviews, with no message or file content. They are off until you do. Leaving them off, or turning them off again, is free and works the same for everyone. You can also choose to send us a check you think was wrong: the plugin masks names and contact details and leaves out tool results and file contents on your machine first and shows you exactly what will be sent. The privacy policy explains both. We use them to fix and improve Sentrook. Changes are made by people at FIDU; Sentrook does not change itself.

## **10. Our responsibility to you**

Nothing in these terms limits anything that the law does not allow us to limit, including liability for death or personal injury caused by negligence, for fraud, and your legal rights as a consumer.

Subject to that:

- we are not liable for loss caused by an action Sentrook missed or wrongly flagged, by the service being unavailable, or by something your agent did;
- we are not liable for indirect or consequential loss, or loss of data, profit or business; and
- our total liability to you for anything connected with Sentrook is limited to the greater of £100 and the amount you paid us for Sentrook in the 12 months before the claim.

## **11. Your legal rights**

If you are a consumer, nothing here affects your statutory rights.

## **12. Changes to these terms**

We may change these terms, for example when the law or Sentrook changes. We will give you 30 days' notice by email or in the plugin. The one exception is when a company named in the consent (section 3) must change urgently for security or availability reasons: then we will tell you as soon as possible, and ask for your consent again before any scan goes through the new company. We will ask you to accept the new version, recorded by version, the next time you sign in. If you do not accept, you cannot continue to use Sentrook.

## **13. Open source and trademarks**

The Sentrook code is licensed under the MIT licence. The name Sentrook and its logo are our trademarks and are covered by the trademark policy in the repository ([TRADEMARKS.md](https://github.com/FirstDataUnion/Sentrook/blob/main/TRADEMARKS.md)). You own your content and your data. You give us only the permission we need to run Sentrook for you, and to fix and improve it from the usage statistics, reports and checks the privacy policy describes.

## **14. Law and complaints**

These terms are governed by the law of England and Wales. Courts of England and Wales have non-exclusive jurisdiction. If you live in Scotland or Northern Ireland you can also bring a claim in your local courts.

If you have a complaint, email [hello@firstdataunion.org](mailto:hello@firstdataunion.org) (or [privacy@firstdataunion.org](mailto:privacy@firstdataunion.org) for personal data). We will reply within 30 days.

## **15. Contact**

First International Data Union Ltd, 60a Eynham Road, London, England, W12 0HA. [hello@firstdataunion.org](mailto:hello@firstdataunion.org)
