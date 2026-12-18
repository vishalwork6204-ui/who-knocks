# Who Knocks

A small macOS tool that tells you when something new can reach or change your Mac: who it is, what it did, the likely reason, and what you can do about it.

It checks once a minute. When something changes it shows a popup in plain words, and where possible a button to block it. Nothing is sent anywhere. There is no account, server or tracking.

![Two example popups, one for a remote connection and one for an unknown program](docs/popups.png)

## What it watches

| Area | Examples |
|---|---|
| Network | A program opens a port, another device connects to this Mac |
| Remote access | Remote Login, Screen Sharing or File Sharing turned on, a remote login, remote control tools running |
| Accounts | A new user, a new administrator, a management profile |
| Automatic programs | New or changed launch agents and daemons, new cron jobs |
| Apps | A new app that does not pass the macOS check, unsigned programs run from Downloads or temporary folders |
| Protection | Firewall, FileVault, Gatekeeper or System Integrity Protection turned off |
| Sensitive files | SSH keys, hosts file, sudo rules, shell startup files, proxy settings |
| Browser extensions | Chrome, Edge, Brave and Firefox, only if macOS allows access to those folders |

## Install

You need Apple's command line tools (`xcode-select --install`).

    ./install.sh

It is built on your own Mac and runs as your user. The first check only learns what is normal, so anything already on the Mac at that point is treated as known.

To remove it, run `./uninstall.sh`. Add `--purge` to delete its history too.

## Blocking

Nothing is blocked without your click. Each block asks you to confirm and shows the exact target. Files it removes are kept in `~/Library/Application Support/whoknocks/quarantine`, or in `/private/var/whoknocks-quarantine` when they need administrator rights. Firewall and sharing changes ask for your Mac password through the standard macOS prompt.

## Limits

- It is not an antivirus and does not scan files for malware.
- It checks once a minute, so a very short connection can be missed.
- It shows the other computer and account, not the person behind them.
- "Likely why" is a best guess.
- Software already running as your user could tamper with it.
- Trusting a script covers that exact script and its arguments, not other files it loads.
- macOS normally refuses background access to browser folders, so extensions are usually not watched. The log says so when this happens.

## Files

- History: `~/Library/Logs/whoknocks.log`
- Trusted items: `~/Library/Application Support/whoknocks/trusted.json`
- Temporary folders to skip: `~/Library/Application Support/whoknocks/ignore.txt`, one path per line
