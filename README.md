# Khazna

> **Warning: no independent security expert has audited Khazna.** It is provided as is, with no
> warranty. Do not make it the only copy of anything you cannot afford to lose.

Khazna (خزنة, "safe") is a private Windows drive stored in your own Telegram account. Files are
encrypted on this computer before they are sent; Telegram only stores unreadable data.

It was written from scratch after studying how Tele2Drive behaves. It contains none of its code.

## Start

Double-click `start.bat`. The first start asks for:

1. a passphrase (at least 12 characters), and shows a recovery code once: **write it down**
2. your own `api_id` and `api_hash` from <https://my.telegram.org/apps>
3. your Telegram login, by QR code or phone number

Lose both the passphrase and the recovery code and the files cannot be opened by anyone.

## How it protects you

| Risk | Protection |
|---|---|
| Telegram, or someone in your Telegram account, reads your files | AES-256-GCM encryption is always on, for contents, names, folders and the index |
| Stored data is changed, swapped or cut short | Every 512 KB piece is authenticated; damaged data is refused, not opened |
| Someone guesses the passphrase | scrypt with 128 MB of memory per guess |
| Someone copies Khazna's folder from this PC | Login, app key and index are encrypted with your passphrase |
| The app sends data elsewhere | It connects only to Telegram's published addresses; no telemetry, no update check |
| Another program or a web page uses the drive's local server | Local only, random secret per session, web requests refused |
| A bad package slips in | Eight direct packages with exact versions, install scripts disabled |

## What it cannot do

- Harmful software already running in your Windows account can see what you can see while Khazna is unlocked.
- Telegram can see that the channel exists, the approximate size of files, and when you upload.
- Telegram could delete data, close the account, or show a new computer an old version of the index.
- The drive letter lets Windows keep temporary readable copies of opened files. The Files page does not.
- No independent expert has audited it. Keep another copy of anything irreplaceable.

## Drive letter

*Basic mode* works immediately, but Windows normally limits files to 50 MB there. *Full mode* removes
the limit and needs rclone and WinFsp: `npm run get-drive-tools` downloads the official releases,
checks their SHA-256, and tells you how to install WinFsp.

## For developers

| Path | Job |
|---|---|
| `src/crypto.js` | all encryption |
| `src/tree.js` | file index, merging, trash |
| `src/drive.js` | encrypt, upload, read, sync, repair |
| `src/telegram.js` | the only network code |
| `src/webdav.js`, `src/mount.js` | local server and drive letter |
| `src/local.js` | encrypted files in `%APPDATA%\Khazna\vault` |
| `src/controller.js` | login, lock, settings |
| `main.js`, `preload.cjs`, `renderer/` | the window |

`npm test` runs the tests, `npm run test:ui` drives the real window with fake storage,
`npm run test:windows-drive` checks a real drive letter, `npm run audit` checks the packages.

## License

MIT, see [LICENSE](LICENSE). Borrowed code is credited in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
