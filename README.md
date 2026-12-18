# Txtshell

A fast, local-first, end-to-end encrypted notes app that runs in your browser. **[txtshell.com](https://txtshell.com)**

Notes are saved instantly to your browser's own storage (IndexedDB), with no network in the way. Run `/encrypt`
and they're encrypted with a key that never leaves your device in readable form. Sync is optional and stays
end-to-end encrypted: no server, ours included, can read your notes.

## Three ways to use it

1. **Local (free, no account).** Open the site and type. `/encrypt` locks your notes with a passphrase;
   `/export` and `/import` move an encrypted backup file between devices.
2. **Cloud sync (Txtshell account).** Run `/account`: sign up with your email, then add a passkey. Your notes
   are encrypted on your device, and we store only ciphertext. Your key is protected by your passkey and by
   **12 words** you write down, which get you back in if a passkey is lost. Free during early access: the
   first 1,000 accounts stay free until 31 October 2027.
3. **Self-hosted sync.** Deploy [txtshell-sync](https://github.com/gitkvn/txtshell-sync), a small Cloudflare
   Worker on your own account. Then run `/encrypt` and `/sync setup` in the app. On txtshell.com, the Worker
   URL must be its `*.workers.dev` address.

**Txtshell Capture** is a [Chrome extension](https://chromewebstore.google.com/detail/txtshell-capture/lljeedmehmobfijlmeeapdldinnmkifd)
that saves a thought with the current page's title and address. The capture is delivered into your open
Txtshell tab and encrypted there like any other note.

## Keys and commands

| | |
|---|---|
| ⌘/Ctrl + ⏎ | save the block |
| ⌘/Ctrl + K, or `word//` ⏎ | search (several words match only blocks containing all of them; `#tags` and `@mentions` work too). Results are grouped by shared tag, person, linked site or week, under a timeline; **List** shows them by date |
| Shift + ⏎ on a result | edit it · ⌘/Ctrl + Shift + ⏎ or `/re` reopens the most recent block |
| ⌘/Ctrl + Shift + F | find and replace in the editor |
| Esc | back to the editor from anywhere |
| `/t` `/y` `/w` · `/ta` `/ya` `/wa` · `/otd` | today, yesterday, last week (by save · by creation or edit) · on this day |
| `/pin` | pinned blocks (☆ on a block pins it) |
| `/encrypt` · `/encrypt change` · `/encrypt off` · `/lock` | passphrase encryption |
| `/export` · `/export plain` · `/import` · `/wipe` | backups, and erasing this device |
| `/account` (`devices`, `phrase`, `signout`, `leave`, `delete`) | Cloud sync |
| `/sync setup` · `/mirror` · `/port` · `/pull` · `/inbox` | self-hosted sync: connect, pair another browser, fetch, triage captures |
| `/font 12` · `/sym` (or `;;`) | font size · symbol palette |
| `/q` (⌘/Ctrl + Shift + H) · `/about` | the full reference · the quick start |

## Security model, briefly

- Notes are encrypted with AES-256-GCM under a key generated on your device. A passphrase (PBKDF2, 600,000
  iterations), a passkey (WebAuthn PRF) or your 12 words unlock that key locally. None of them is uploaded.
- Any sync server, ours or yours, stores only ciphertext. It does see metadata: sizes, times and IP addresses.
- A strict Content-Security-Policy (`script-src 'self'`, no inline script or eval) and Subresource Integrity on
  the vendored QR library keep foreign code away from the page that holds your unlocked key.
- Honest limit: nobody can recover a lost key. Keep an `/export`, your 12 words, or a second device.

## What's open, and what isn't

Everything that runs in your browser is in this repository and open source: the app, every line of
encryption, key handling, and the sync client for both Cloud sync and self-hosted sync. That's where your notes
are encrypted, so it's what you need to read to trust Txtshell. txtshell.com serves these exact files (see
[Verify what txtshell.com serves](#verify-what-txtshellcom-serves)).

Two parts are not public:

- **The Cloud sync backend** (the service behind `/account`). It stores only ciphertext, your key in encrypted
  form, public keys, and your email and account records. It never receives your passphrase, your passkey's
  secret, your 12 words, your key or the text of your notes. You don't have to take our word for it: everything
  the browser sends is in `app.js` and `central.js`, and you can watch it in your browser's network panel.
- **The Txtshell Capture extension's source.** It doesn't encrypt anything. It hands your capture to an open
  Txtshell tab, which encrypts it like any other note. Until a tab is open, captures wait in the extension's
  local storage on your computer. You can inspect the installed code from the Chrome Web Store package.

If you'd rather not depend on our backend at all, use the app on its own (local, with encrypted export) or run
your own sync Worker: [txtshell-sync](https://github.com/gitkvn/txtshell-sync) is open source too.

## Verify what txtshell.com serves

txtshell.com is deployed by hand from a commit on `main`, and only the site files are uploaded. To check:

```sh
git clone https://github.com/gitkvn/txtshell && cd txtshell
for f in app.js central.js intro-boot.js theme-boot.js explainer.js bip39-english.js qrcode.js styles.css logo-shell.svg; do
  [ "$(shasum -a 256 < $f)" = "$(curl -sL https://txtshell.com/$f | shasum -a 256)" ] && echo "same  $f" || echo "DIFF  $f"
done
[ "$(shasum -a 256 < index.html)" = "$(curl -sL https://txtshell.com/ | shasum -a 256)" ] && echo "same  index.html" || echo "DIFF  index.html"
```

`/privacy`, `/terms` and `/privacy-extension` differ in one way: on those pages, Cloudflare hides our email
address from spam bots by rewriting the `mailto:` links and adding its small decode script. A difference just
after a new commit means it hasn't been deployed yet.

## Run it locally

There's no build step: it's static files. Serve the folder (e.g. `python3 -m http.server 8080`) and open
http://localhost:8080. Account features need the Cloud sync backend, so they don't work locally.

## License

Copyright (C) 2026 Kavan Ravi.

Txtshell is free software: you can redistribute it and/or modify it under the terms of the
[GNU Affero General Public License, version 3](LICENSE). If you run a modified version for other people over a
network, you must offer them its source code.

## Security

Found a problem? Email hello@txtshell.com.
