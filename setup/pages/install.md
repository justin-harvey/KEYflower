# Install

## Before you start

- **Node.js 24 or newer.** KEYflower uses the post-quantum algorithms that
  ship inside Node 24 itself, so it adds no other dependencies.
- macOS, Linux or Windows. Binding a key to a TPM chip
  ([Lock it to this computer](setup:lock-to-computer)) needs Linux.

## 1. Check your Node version

```bash
node --version        # v24.0.0 or newer
```

## 2. Install the kf command

```bash
npm i -g keyflower
kf --help             # every command, with its flags
```

The package installs two names for the same program, `kf` and `keyflower`.

## 3. Know where your keys live

- Your flowers (key files) go in `~/.keyflower/` by default. Set
  `KEYFLOWER_HOME` to use another folder, or pass `-f FILE` to any command.
- `kf` asks for your passphrase without echoing it. For scripts and pipes,
  set `KEYFLOWER_PASSPHRASE` instead:

```bash
export KEYFLOWER_PASSPHRASE='a long passphrase only you know'
```

Anything that can read your environment can read that variable, so use it
for automation, not on a shared machine.

## Check it worked

`kf --help` prints the command list and the default file locations. Next:
[Plant your first key](setup:first-key), or
[Check your install](setup:check-install) to run the test suite yourself.

## Learn how it works

- [Start here](wiki:index): what KEYflower is, in one page.
- [CLI reference](wiki:cli): every command and flag, generated from the code.
- [Library API](wiki:library-api): use KEYflower from your own Node code.
