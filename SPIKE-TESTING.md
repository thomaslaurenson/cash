# Testing the cash jump host spike

`cash spike` logs in to Vault through the jump host, waits at a prompt, then revokes its token. It works on Linux; these runs check macOS and Windows.

## Setup

- Build from the `feature/jump-host-spike` branch with Go 1.27 or later: `go build -o cash .` (`go build -o cash.exe .` on Windows). Or use the binary you were sent.
- Use a passphrase-protected key that the jump host accepts.
- On Windows, use PowerShell in Windows Terminal. `ssh-add` needs the ssh-agent service running; if it is not, skip the second run of test 3.
- `ssh-add -D` empties your ssh agent. Run `ssh-add` afterwards to put your keys back.

Every run starts with this command, called `SPIKE` below. On Windows, use `.\cash.exe` instead of `./cash`. Replace the example.org names with the real ones, and add `--ca-cert <file>` if Vault's certificate comes from an internal CA.

```text
./cash spike --via jump --jump jdoe@jump.example.org --jump-key $HOME/.ssh/id_ed25519 --address https://vault.example.org:8200 --method ldap
```

## Tests

1. **Prompts in order.** Run `ssh-keygen -R jump.example.org`, then `ssh-add -D`, then `SPIKE`. Answer the host key question, the passphrase, and your username and password, then press Enter at the menu. Each prompt should appear only after the previous one is answered. Expect `token revoked` and exit 0.
2. **Ctrl-C at the menu.** Run `SPIKE`, log in, then press Ctrl-C at the menu. Expect `backed out`, `token revoked over the existing connection`, `[*] cancelled` and exit 1.
3. **Ctrl-C at a line prompt.** Run `SPIKE --wait line`, log in, then press Ctrl-C at the prompt. Exit 130. Do this twice:
   - once after `ssh-add -D` (Linux gives `[!] could not revoke the token`);
   - once after `ssh-add $HOME/.ssh/id_ed25519` (Linux gives `token revoked ... (ssh in batch mode)`).
4. **Idle.** Run `ssh-add -D`, then `SPIKE`, and log in. Leave the menu open for 6 minutes, then press Enter. Expect a second passphrase prompt, `token lookup answered over a new connection`, and exit 0.
5. **Ctrl-C before login.** Run `ssh-add -D`, then `SPIKE`, and press Ctrl-C at ssh's passphrase prompt. Repeat, this time pressing Ctrl-C at cash's password prompt. Each run should exit 130, and the terminal should show what you type afterwards.

## Send back

For each run:

- The full terminal output. It never shows your password or token.
- The exit code. On macOS run `echo $?`; on Windows run `$LASTEXITCODE`.
- Any ssh process left running. On macOS run `pgrep -fl "ssh -W"`; on Windows run `Get-Process ssh`.

Once, at the end:

- Your OS version and terminal.
- The output of `ssh -V`.
- Whether your ssh config sets `UseKeychain` or `AddKeysToAgent`.

If a run goes wrong, repeat it with `--debug` added and send that output too.
