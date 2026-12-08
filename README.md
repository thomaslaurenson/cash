# cash

![Release Build](https://img.shields.io/github/actions/workflow/status/thomaslaurenson/cash/tag.yml?style=flat&label=release&logo=github) ![Main Build](https://img.shields.io/github/actions/workflow/status/thomaslaurenson/cash/main.yml?style=flat&label=main&logo=github)

![Release Version](https://img.shields.io/github/v/release/thomaslaurenson/cash?style=flat&logo=github) ![Release downloads](https://img.shields.io/github/downloads/thomaslaurenson/cash/total?style=flat&label=downloads&logo=github)

![Go Version](https://img.shields.io/github/go-mod/go-version/thomaslaurenson/cash?style=flat&logo=go) ![Code Coverage](https://img.shields.io/badge/Coverage-82.4%25-blue?style=flat&logo=go)

A command-line tool that signs SSH keys with a Vault SSH CA, reaching Vault directly or through a jump host, as one binary for Linux, macOS and Windows

## Overview

The name is CA plus SSH, and cash is what comes out of a vault.

An SSH certificate authority (CA) is a signing key that your servers trust. Vault holds the CA, and signs a certificate for your key that is valid for a few hours. A server then accepts that key without it being in any `authorized_keys` file. cash logs in to Vault and asks it to sign your key. It writes the certificate beside the key, where `ssh` finds it. Everything after that is ordinary `ssh`.

Why not use the Vault CLI? It can sign a key with `vault write <mount>/sign/<role>`. You still generate the key, pass in its public half and save the certificate yourself, for one CA at a time. It also needs a tunnel of its own to reach a Vault that sits behind a jump host. A jump host is a server you connect through with `ssh` to reach a network you cannot reach directly. cash does all of this in one command, with no `vault` CLI and no `ssh-keygen`.

**cash is designed to do exactly what its arguments and config say.** It does not guess a value. It does not try one route to Vault and fall back to another. At a terminal it asks for anything it was not given. Without a terminal, a missing value is an error that names the flag to pass, so a script fails at once instead of hanging.

cash is in development, and no release has been published yet. Signing works today with a config file and favourites, or with a vault given entirely by flags, directly or through a jump host. It is tested on Linux against Vault 2.2.2. At a terminal, cash asks for a favourite, vault, CA, role or principal it was not given, from menus. `--key`, `--new-key` and `--json` are designed but not built yet. Nor are the `ls`, `cas` and `check` commands. This README describes them as they will work. macOS and Windows are untested.

## Installation

cash is a single binary. It runs the first `ssh` on your `PATH`, and only to reach Vault through a jump host. On Windows, that should be the OpenSSH client built into Windows. `cash check` warns when it finds the `ssh` that comes with Git for Windows.

No release has been published yet. Until the first one, build cash from a clone, which needs the Go version named in `go.mod`:

```sh
git clone https://github.com/thomaslaurenson/cash.git
cd cash
make build
```

`make build` writes the binary to `dist/cash`. Copy it to a directory on your `PATH`.

Once releases exist, download a binary from the [releases page](https://github.com/thomaslaurenson/cash/releases), or use the installer script:

```sh
curl -fsSL https://github.com/thomaslaurenson/cash/releases/latest/download/install.sh | bash
```

On Windows, use the PowerShell installer script:

```powershell
irm https://github.com/thomaslaurenson/cash/releases/latest/download/install.ps1 | iex
```

You can also install with Go:

```sh
go install github.com/thomaslaurenson/cash@latest
```

## Usage

Run `cash` with the name of a favourite, or name a CA with `--ca`. At a terminal, `cash` on its own offers a menu of your favourites. Its last entry leads to menus of vaults, CAs and principals.

```sh
cash                      # choose a favourite, or a vault, CA and principal, then sign
cash mgmt                 # sign the favourite named "mgmt"
cash mgmt deploy          # sign several favourites, logging in once per vault
cash --all                # sign every favourite, logging in once per vault
cash --vault prod --ca ssh_ca_management              # sign with a CA on a configured vault
cash --address https://vault.example.org --method ldap --ca ssh_ca_management   # a one-off vault, no config

cash save mgmt --vault prod --ca ssh_ca_management    # sign, then save the target as the favourite "mgmt"
cash save mgmt --address https://vault.example.org --method ldap --ca ssh_ca_management   # the same, saving the vault too
cash ls                   # list local certificates and the time they have left
cash ls --short           # certificate names only
cash cas                  # list what each vault offers (logs in)
cash cas --vault prod     # the same, for one vault
cash check                # check the config, ssh, and that each vault is reachable
cash version              # print the version
cash completion bash      # print a completion script
```

A target is what cash signs for: a favourite, or a CA on a vault. A bare argument is always a favourite. A name that is not one is an error listing your favourites, and is not tried as a CA. A CA is named by its mount path, exactly as Vault shows it, such as `ssh_ca_management`. `--vault` names the configured vault that the `--ca` targets are on.

stdout carries a private key path for every target, whether cash signed it or found it still current. That is what makes `ssh -i "$(cash mgmt)" host` work. Prompts and progress go to stderr.

### Sign through a jump host

Use this when Vault is only reachable from a network you reach through a jump host. cash and `ssh` can share one entry in `~/.ssh/config` for the jump host. cash tunnels to Vault through it, `ssh` reaches your servers through it, and the servers accept the key cash signs:

```text
# The jump host, logged in to with your usual key
Host bastion
    HostName bastion.example.org
    User jdoe
    IdentityFile ~/.ssh/id_ed25519

# Servers behind the jump host, using the key cash signs
Host *.internal.example.org
    User admin
    IdentityFile ~/.ssh/ssh_ca_management
    IdentitiesOnly yes
    ProxyJump bastion
```

Sign through the alias, then connect through it:

```console
$ cash --address https://vault.example.org \
       --method ldap --username jdoe --jump bastion \
       --role '{mount}_role' --ca ssh_ca_management
[*] Connecting to vault.example.org via bastion
[?] Password for jdoe:
[?] Select a principal: admin
[+] Signed ssh_ca_management for admin, valid until 2026-12-02 06:14
/home/jdoe/.ssh/ssh_ca_management
$ ssh web01.internal.example.org
```

The `[*]` line names the route cash took. The `[+]` line names the CA, the principal and when the certificate expires. The last line is the key path, the one line on stdout.

cash hands `--jump bastion` to `ssh` unchanged, and runs `ssh -W vault.example.org:443 bastion`. The `HostName`, `User` and `IdentityFile` from `Host bastion` apply, along with your agent and `known_hosts`. In a config file the same alias is `"jump": "bastion"`.

With `--jump`, every connection goes through the jump host. Without it, cash connects directly. It does not try one and fall back to the other.

The key file takes the CA's mount path as its name, and the certificate is written beside it as `~/.ssh/ssh_ca_management-cert.pub`. `ssh` looks for a `-cert.pub` file next to every `IdentityFile`, so the ssh config needs no `CertificateFile` line. `ssh web01.internal.example.org` matches the second block, so it offers the signed key and goes through the same jump host.

### Every day, with a config file

Save a vault and a favourite on it with one `cash save` line. It signs as `cash` does. Then it saves `--address` and the vault flags as the vault `prod` in `~/.cash/config.json`, and the CA, role and principal as the favourite `mgmt`:

```console
$ cash save mgmt --vault prod --address https://vault.example.org \
       --method ldap --username jdoe --jump bastion \
       --role ssh_ca_management_role --ca ssh_ca_management
[*] Connecting to vault.example.org via bastion
[?] Password for jdoe:
[?] Select a principal: admin
[+] Signed ssh_ca_management for admin, valid until 2026-12-02 06:14
[+] Saved vault prod
[+] Saved favourite mgmt
/home/jdoe/.ssh/ssh_ca_management
```

A favourite on a vault already in the config needs only the vault's name:

```sh
cash save deploy --vault prod --ca ssh_ca_deploy
```

Nothing is saved unless the sign succeeds. After that, the daily run is one word:

```sh
cash mgmt
ssh web01.internal.example.org

# Only ask for a password when less than 2 hours are left
cash mgmt --min-valid 2h

# Sign and connect in one line
ssh -i "$(cash mgmt)" admin@10.0.1.5

# On site, where Vault is reachable without the jump host
cash --vault prod-onsite --ca ssh_ca_management
```

With `min_valid` set, a run that finds the certificate still current asks for nothing, and still prints the key path:

```console
$ cash mgmt
[*] ssh_ca_management is valid for another 9h 12m, not signing
/home/jdoe/.ssh/ssh_ca_management
```

`cash ls` shows the certificates you hold:

```console
$ cash ls
NAME               PRINCIPALS  EXPIRES
ssh_ca_management  admin       11h 42m
ssh_ca_deploy      deploy      expired
```

With one vault configured, you can leave out `--vault` at a terminal, and cash says which vault it used. A script always names it.

### Share a setup

A team shares its vaults and favourites as `cash save` lines in its own docs, and each person runs them once. Leave out what is personal. cash asks for the username when `--username` is not given, and ssh config supplies the user and key for the jump host:

```sh
cash save mgmt --vault prod --address https://vault.example.org --method ldap \
     --jump bastion.example.org --role ssh_ca_management_role --ca ssh_ca_management
cash save deploy --vault prod --address https://vault.example.org --method ldap \
     --jump bastion.example.org --role ssh_ca_deploy_role --ca ssh_ca_deploy
```

Both lines give `prod` the same settings, so the second uses the vault the first saved. cash never changes a vault in the config, so a `--vault` that names one with other settings is an error. Without `--vault`, cash uses the vault that has the same settings, or adds one named after the favourite. `--role` is saved with the favourite rather than the vault, so a vault's own `role` setting does not count.

Without `--username` in the lines, cash asks for it at every sign. To save it with the vault, add `--username` to every line.

### Without a config file

`--address` defines a one-off vault, and the other flags fill in what the config would. The flags match the config keys, so `--tls-server-name` sets `tls_server_name`. Favourites need a configured vault, and so do `--vault` and `--all`, so on a plain `cash` run they are errors with `--address`. `cash save` keeps the vault in the config instead (see Share a setup).

```sh
cash --address https://vault.example.org \
     --method ldap --username jdoe \
     --jump jdoe@bastion.example.org \
     --role ssh_ca_management_role --principal admin \
     --ca ssh_ca_management

# With no ssh config entry, name the jump host and key yourself
ssh -J jdoe@bastion.example.org -i ~/.ssh/ssh_ca_management admin@web01.internal.example.org
```

In PowerShell, end each continued line with a backtick:

```powershell
cash --address https://vault.example.org `
     --method ldap --username jdoe `
     --jump jdoe@bastion.example.org `
     --role ssh_ca_management_role --principal admin `
     --ca ssh_ca_management

ssh -J jdoe@bastion.example.org -i $HOME\.ssh\ssh_ca_management admin@web01.internal.example.org
```

The smallest run is `cash --address https://vault.example.org --method ldap`. At a terminal it asks for the username and password, then offers menus for the CA, role and principal. Without a config file, these are the arguments you must give:

| When | You must give |
|---|---|
| Always | `--address` and `--method` |
| Vault is behind a jump host | `--jump` |
| The address is an IP, or a name not on Vault's certificate | `--tls-server-name`, with the name the certificate carries |
| No terminal, as in scripts and Ansible | `--ca`, `--role`, `--principal` and `--password-stdin`, plus `--username` for `ldap` or `userpass` |

### Scripts and Ansible

Without a terminal, cash does not prompt. It does not choose either, even when there is a single option. A script that works today then keeps doing the same thing the day a vault gains a second role. Anything cash would have asked for is an error naming the flag that supplies it.

Pipe the password with `--password-stdin`, and use `--json` for output a script can parse:

```sh
printf '%s\n' "$VAULT_PASS" | cash --address https://vault.example.org \
     --method ldap --username jdoe --password-stdin \
     --role ssh_ca_management_role --principal admin \
     --json --ca ssh_ca_management
```

In CI, pipe a token instead. cash uses a token you supply as it is, and does not revoke it:

```sh
printf '%s\n' "$VAULT_TOKEN" | cash --address https://vault.example.org \
     --method token --password-stdin \
     --role ssh_ca_deploy_role --principal deploy \
     --json --ca ssh_ca_deploy
```

cash reads no environment variables for its settings, including the Vault CLI's `VAULT_ADDR` and `VAULT_TOKEN`. A variable left set for another tool cannot redirect a login or supply a token. To use one, pipe it as above. The one variable cash reads is `NO_COLOR`, which turns off the colour in its menus and changes nothing else.

`--json` prints an array with one object per target, in target order:

| Field | Holds |
|---|---|
| `vault` | The vault's name in the config, or the address of a one-off vault |
| `ca` | The CA's mount path |
| `role` | The role it signed with |
| `principal` | The principal the certificate was signed for |
| `key` | The private key path |
| `certificate` | The certificate path |
| `valid_after`, `valid_before` | When the certificate is valid, as RFC 3339 times |
| `signed` | Whether this run signed it, rather than finding it still current |
| `error` | Why the target failed, on a target that did |

With several targets, a failure on one does not stop the others. The targets that succeeded still print their key paths, and the exit code is 1:

| Exit code | Meaning |
|---|---|
| 0 | Success, including a target skipped as still current |
| 1 | Any failure, with a `[!]` line on stderr, or a menu you backed out of |
| 130 | Interrupted |

### Flags

These go on the bare invocation, which signs, and on `cash save`, apart from `--all`:

| Flag | Description | Default |
|---|---|---|
| `--ca` | CA to sign with, by its mount path; repeatable | Chosen from a menu at a terminal |
| `--vault` | Configured vault the `--ca` targets are on | The only vault, at a terminal |
| `--principal`, `-n` | Principal to sign for, one per certificate | Chosen from the role at a terminal |
| `--role` | Role to sign with, where `{mount}` stands for the mount path | The vault's `role`, else chosen at a terminal |
| `--ttl` | Requested lifetime, sent to Vault as given | The role's default |
| `--key` | Existing private key to sign instead of `<key_dir>/<name>` | |
| `--new-key` | Generate a fresh key pair before signing | `false` |
| `--force` | Sign even when the current certificate has `min_valid` left | `false` |
| `--replace` | Replace a valid certificate signed by a different CA without asking | `false` |
| `--all` | Sign every favourite | `false` |
| `--password-stdin` | Read the password or token from stdin, one line per vault | `false` |
| `--json` | Print the result as JSON | `false` |

Each vault setting also has a flag, listed under Configuration. `--principal`, `--role` and `--ttl` apply to every target in a run. `--key` needs exactly one target, and `cash save` signs exactly one.

| Command | Flag | Description |
|---|---|---|
| `ls` | `--short`, `-s` | Print certificate names only |
| `cas` | `--short`, `-s` | Print CA names only |
| all | `--debug` | Write diagnostics to stderr |

## Configuration

cash keeps its files in `~/.cash/`, or `%USERPROFILE%\.cash\` on Windows, and creates the directory when it first needs it. `config.json` holds your vaults. `cash save` adds a vault to it when you give the vault as flags, and you can also write it by hand.

A vault, in lower case, is an entry in this file: one way of reaching one Vault server. For example, this config has the same Vault twice. One entry goes through the jump host, and the other is for when you are on site:

```json
{
  "version": 1,
  "vaults": {
    "prod": {
      "address": "https://vault.example.org",
      "method": "ldap",
      "username": "jdoe",
      "role": "{mount}_role",
      "jump": "bastion"
    },
    "prod-onsite": {
      "address": "https://vault.example.org",
      "method": "ldap",
      "username": "jdoe",
      "role": "{mount}_role"
    }
  }
}
```

`jump` alone decides the route, so a second route needs a second entry. Both entries reach the same Vault, so their CAs have the same mount paths and they share key files. A certificate signed through either one is used by `ssh`.

Each setting has a key in the config and a flag that overrides it for one run. `key_dir` and `min_valid` sit at the top level of the config, and the rest belong to a vault:

| Config key | Flag | Default | Use it for |
|---|---|---|---|
| `key_dir` | `--key-dir` | `~/.ssh` | Writing key pairs and certificates somewhere else |
| `min_valid` | `--min-valid` | None: always sign | Skipping the sign while the certificate has at least this long left, such as `1h` |
| `address` | `--address` | None: required | The Vault URL. cash connects to its host and port on every route |
| `method` | `--method` | None: required | `ldap`, `userpass` or `token` |
| `auth_path` | `--auth-path` | The method name | An auth method enabled at a path other than its name |
| `username` | `--username` | Asked for | The login name for `ldap` and `userpass` |
| `ca_cert` | `--ca-cert` | The system trust store | A Vault whose TLS certificate is signed by a private CA, given as a PEM file |
| `tls_server_name` | `--tls-server-name` | The host in `address` | An address the TLS certificate does not carry, such as an IP |
| `role` | `--role` | Chosen from the mount's roles at a terminal | Naming the role on every mount. `{mount}_role` gives `ssh_ca_management_role` |
| `key_prefix` | `--key-prefix` | None | Two vaults that each have a CA at the same mount path |
| `jump` | `--jump` | None: connect directly | A jump host: `[user@]host[:port]` or an ssh config alias |
| `jump_key` | `--jump-key` | Your ssh config and agent | A key for the jump host that ssh would not otherwise use |

An unknown key is an error that names it, so a typo is caught. So is a `version` other than 1. A leading `~` in a path is your home directory, on Windows too.

### When the jump host cannot resolve Vault

cash always connects to the host in `address`, and through a jump host it is the jump host that looks the name up. If it cannot, as with split DNS, give the address as an IP that the jump host can reach. Then put the name on Vault's certificate in `tls_server_name`. Progress lines still show the name:

```json
"prod": {
  "address": "https://10.0.0.10",
  "tls_server_name": "vault.example.org",
  "method": "ldap",
  "username": "jdoe",
  "jump": "bastion"
}
```

As flags, that is `--address https://10.0.0.10 --tls-server-name vault.example.org`.

### Favourites

`cash save <name>` writes a favourite to `favourites.json`, which you can also edit by hand:

```json
{
  "version": 1,
  "favourites": [
    {
      "name": "mgmt",
      "vault": "prod",
      "ca": "ssh_ca_management",
      "role": "ssh_ca_management_role",
      "principal": "admin"
    }
  ]
}
```

Only `name`, `vault` and `ca` are required. `cash save` records the role and principal the sign used, so the favourite signs without asking Vault for them again.

### Files cash writes

| What | Where |
|---|---|
| Key pair | `<key_dir>/<name>` and `<name>.pub`, where `<name>` is the CA's mount path with any `key_prefix` in front and each `/` as `_` |
| Certificate | `<name>-cert.pub`, beside the key, where `ssh` loads it automatically |
| CA fingerprints | `~/.cash/known_cas.json`, written by cash to tell a certificate from this vault's CA from one signed elsewhere |

For example, a CA at `team/infra` on a vault with `"key_prefix": "prod_"` gives the key `~/.ssh/prod_team_infra`, and the certificate `~/.ssh/prod_team_infra-cert.pub`.

cash reuses an existing key whatever its type. A new key is ed25519, with no passphrase, since it is useless without a certificate that expires within hours. Every file is written readable by you alone, and a failed sign leaves the old key and certificate untouched.

The Vault token stays in memory and is not written to disk. cash revokes a token it got by logging in when it exits, and leaves a token you supplied alone.

## Development

cash needs the Go version named in `go.mod`. `make help` lists every target. Before you push, run everything CI runs:

```sh
make ci
```

`make test` runs the unit and functional tests, and `make build` writes `dist/cash`.

## Credits

cash's command line, picker and favourites follow [smount](https://github.com/thomaslaurenson/smount), which mounts remote directories over SSH.

## Disclaimer

cash is an independent project. It is not affiliated with, authorised by or endorsed by HashiCorp.

Vault is a trademark of HashiCorp. All other trademarks are the property of their respective owners.
