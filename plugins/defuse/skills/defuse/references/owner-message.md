# Owner messages

Neutral wording: describe what the malware did, never whose fault it was. Replace the `<…>` parts. Offer the user a short version (chat) and a formal one (email).

## Short (chat)
> Hi <name>, a malware that hides inside project config files got into some of our repos. When anyone runs an infected project (`npm run dev`/`build`), it infects that computer, steals `.env` secrets, and uses that person's GitHub access to push itself into other repos.
>
> In **<repo>** it was on: <branches>. <It's been cleaned without touching anyone's work. | Could you give me write access so I can clean it?>
>
> Please: don't push old local copies of these branches (pull fresh first), and if you ran them since <date>, check your machine and rotate the project's secrets.

## Formal (email)
> Subject: Security issue in <repo>: injected code removed / action needed
>
> Hi <name>,
>
> **What happened.** Malicious code was inserted into `<file>` in <repo> on <date(s)>. It runs whenever the project is started, built or tested. It collects credentials from `.env` files and uses the GitHub access on that machine to push the same code into other repositories, disguised as existing commits.
>
> **Affected branches.** <table: branch · bad SHA · fixed by (reset to SHA / commit SHA) · time>
>
> **Actions taken.** <Each branch was reset to its pre-injection commit or cleaned with a commit that removes only the injected code; every change was verified. | No changes yet: I need write access to clean it.>
>
> **Recommended.**
> 1. Anyone who ran these branches since <date>: scan or reinstall the machine, then change their GitHub password and revoke tokens/SSH keys.
> 2. Rotate the API keys and passwords the project uses, including on deploy platforms and CI.
> 3. Pull the cleaned branches before continuing; don't push older local copies.
> 4. Block force-pushes on all branches and require signed commits on the default branch (GitHub rulesets; private repos need the Team plan for orgs or Pro for personal accounts).
>
> Happy to go through any of this.

## Asking for access
> Hi <name>, please give me **write** access to these repositories so I can remove the malicious code: <list>. Several `production`/`staging` branches are affected, so please make sure nobody builds or deploys from them until they're cleaned.
