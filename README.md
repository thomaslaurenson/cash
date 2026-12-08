# cash

![Release Build](https://img.shields.io/github/actions/workflow/status/thomaslaurenson/cash/tag.yml?style=flat&label=release&logo=github) ![Main Build](https://img.shields.io/github/actions/workflow/status/thomaslaurenson/cash/main.yml?style=flat&label=main&logo=github)

![Release Version](https://img.shields.io/github/v/release/thomaslaurenson/cash?style=flat&logo=github) ![Release downloads](https://img.shields.io/github/downloads/thomaslaurenson/cash/total?style=flat&label=downloads&logo=github)

![Go Version](https://img.shields.io/github/go-mod/go-version/thomaslaurenson/cash?style=flat&logo=go) ![Code Coverage](https://img.shields.io/badge/Coverage-90.6%25-blue?style=flat&logo=go)

A command-line tool that signs SSH keys with a Vault SSH CA, reaching Vault directly or through a jump host, as one binary for Linux, macOS and Windows

## Overview

The Vault CLI can sign a key with `vault write <mount>/sign/<role>`. You still generate the key, pass in its public half and save the certificate yourself, one CA at a time. A Vault behind a jump host also needs a tunnel of its own. cash does all of this in one command, with no `vault` CLI and no `ssh-keygen`. It writes the certificate beside the key, where `ssh` finds it.

## Installation

cash is a single binary. It runs the first `ssh` on your `PATH`, and only to reach Vault through a jump host. On Windows, that should be the OpenSSH client built into Windows.

Download a binary from the [releases page](https://github.com/thomaslaurenson/cash/releases), or use the installer script:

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

To build from a clone, which needs the Go version named in `go.mod`, run `make build`. It writes the binary to `dist/cash`, for you to copy to a directory on your `PATH`.

## Usage

`cash sign` signs a key with a CA on Vault, and `cash save` signs one and keeps its settings as a favourite. `cash` on its own lists your favourites.

### Sign a key

Use this to try cash, or when you can reach Vault directly. Name Vault with `--address`, and nothing needs setting up first. At a terminal, cash asks for anything it was not given, here the password and the principal:

```console
$ cash sign --address https://vault.example.org --auth-method ldap \
       --auth-username jdoe --role ssh_ca_management_role --ca ssh_ca_management
[*] Connecting to vault.example.org
[?] Password for jdoe:
[?] Select a principal: admin
[+] Signed ssh_ca_management for admin, valid until 2026-12-02 06:14
/home/jdoe/.ssh/ssh_ca_management
$ ssh -i ~/.ssh/ssh_ca_management admin@web01.example.org
```

The key is named after the CA's mount path, and `ssh` loads its certificate, `ssh_ca_management-cert.pub`, from beside it. In PowerShell, end each continued line with a backtick instead of a backslash.

### Sign through a jump host

Use this when Vault is only reachable through a jump host. Give the jump host with `--jump`, as you would to `ssh -J`:

```console
$ cash sign --address https://vault.example.org --auth-method ldap \
       --auth-username jdoe --jump jdoe@bastion.example.org \
       --role ssh_ca_management_role --ca ssh_ca_management
[*] Connecting to vault.example.org via jdoe@bastion.example.org
[?] Password for jdoe:
[?] Select a principal: admin
[+] Signed ssh_ca_management for admin, valid until 2026-12-02 06:14
/home/jdoe/.ssh/ssh_ca_management
$ ssh -J jdoe@bastion.example.org -i ~/.ssh/ssh_ca_management admin@web02.internal.example.org
```

cash reaches the jump host with `ssh`, so your usual key and agent log you in.

### Use an ssh config

Use this to shorten the `ssh` commands above. One `~/.ssh/config` can hold a server you reach directly, the jump host, and the servers behind it:

```text
# A server you reach directly
Host web01.example.org
    User admin
    IdentityFile ~/.ssh/ssh_ca_management
    IdentitiesOnly yes

# The jump host
Host bastion
    HostName bastion.example.org
    User jdoe

# Servers behind the jump host
Host *.internal.example.org
    User admin
    IdentityFile ~/.ssh/ssh_ca_management
    IdentitiesOnly yes
    ProxyJump bastion
```

Then `ssh` needs only the server's name, and `--jump` can take the alias:

```sh
# After signing directly
ssh web01.example.org

# Sign through the jump host's alias, then connect through it
cash sign --address https://vault.example.org --auth-method ldap \
     --auth-username jdoe --jump bastion \
     --role ssh_ca_management_role --ca ssh_ca_management
ssh web02.internal.example.org
```

cash hands `--jump bastion` to `ssh` unchanged, so the alias's `HostName` and `User` apply. `ssh` loads the certificate from beside each `IdentityFile`, so the config needs no `CertificateFile` line.

### Save a favourite

Use this once you sign with the same CA every day. `cash save` signs as `cash sign` does. Then it saves the vault flags as a vault named `prod`, and the CA, role and principal as a favourite named `mgmt`:

```console
$ cash save mgmt --vault prod --address https://vault.example.org \
       --auth-method ldap --auth-username jdoe \
       --role ssh_ca_management_role --ca ssh_ca_management
[*] Connecting to vault.example.org
[?] Password for jdoe:
[?] Select a principal: admin
[+] Signed ssh_ca_management for admin, valid until 2026-12-02 06:14
[+] Saved vault prod
[+] Saved favourite mgmt
/home/jdoe/.ssh/ssh_ca_management
```

Add `--jump` to save a vault behind a jump host. Nothing is saved unless the sign succeeds. A second favourite on the same vault needs only its name and CA:

```sh
cash save deploy --vault prod --ca ssh_ca_deploy
```

### Sign every day

After that, the daily run is one command per favourite:

```sh
# Sign one favourite, then connect
cash sign mgmt
ssh -i ~/.ssh/ssh_ca_management admin@web01.example.org

# Sign several, logging in once per vault
cash sign mgmt deploy

# Sign and connect in one line, since stdout carries only the key path
ssh -i "$(cash sign mgmt)" admin@web01.example.org
```

`cash sign` does not sign again while a certificate has not expired. It asks for nothing, and still prints the key path. `--force` signs anyway:

```console
$ cash sign mgmt
[*] ssh_ca_management is valid for another 9h 12m, not signing
/home/jdoe/.ssh/ssh_ca_management
```

A vault given with `--address` always signs, because cash keeps no record of its CAs.

`cash` on its own lists your favourites, without connecting:

```console
$ cash
NAME    VAULT  CA                 PRINCIPAL  CERTIFICATE
mgmt    prod   ssh_ca_management  admin      9h 12m left
deploy  prod   ssh_ca_deploy      deploy     expired
```

At a terminal, `cash sign` on its own offers a menu of your favourites. Its last entry leads to menus of vaults, CAs and principals.

### Share a setup

A team shares its vaults and favourites as `cash save` lines in its own docs, and each person runs them once. Leave out what is personal. cash asks for the username when `--auth-username` is not given, and `--jump` without a user logs in to the jump host as your local user, as `ssh` does:

```sh
cash save mgmt --vault prod --address https://vault.example.org --auth-method ldap \
     --jump bastion.example.org --role ssh_ca_management_role --ca ssh_ca_management
cash save deploy --vault prod --address https://vault.example.org --auth-method ldap \
     --jump bastion.example.org --role ssh_ca_deploy_role --ca ssh_ca_deploy
```

The second line finds `prod` already saved with the same settings, and uses it. cash never changes a saved vault, so a `--vault` that names one with other settings is an error.

### Scripts and CI

Without a terminal, cash does not prompt, and does not choose even when there is one option. Anything it would have asked for is an error naming the flag that supplies it. Pipe the password with `--password-stdin`, one line per vault:

```sh
printf '%s\n' "$VAULT_PASS" | cash sign --address https://vault.example.org \
     --auth-method ldap --auth-username jdoe --password-stdin \
     --role ssh_ca_management_role --principal admin \
     --ca ssh_ca_management
```

In CI, pipe a token with `--auth-method token`. cash does not revoke a token you supply, and revokes one it got by logging in.

cash reads no environment variables for its settings, including `VAULT_ADDR` and `VAULT_TOKEN`, so a variable set for another tool cannot redirect a login. The one variable it reads is `NO_COLOR`, which turns off the colour in its menus.

With several targets, a failure on one does not stop the others, and the exit code is 1. A target skipped because its certificate had not expired counts as a success.

Run `cash sign --help` for every flag and its default.

## Configuration

cash keeps its files in `~/.cash/`, or `%USERPROFILE%\.cash\` on Windows. `cash save` writes `config.json`, and you can also write it by hand. A vault is one way of reaching one Vault server, so this config has the same Vault twice, directly and through the jump host:

```json
{
  "version": 1,
  "vaults": {
    "prod": {
      "address": "https://vault.example.org",
      "auth_method": "ldap",
      "auth_username": "jdoe",
      "role": "{mount}_role"
    },
    "prod-jump": {
      "address": "https://vault.example.org",
      "auth_method": "ldap",
      "auth_username": "jdoe",
      "role": "{mount}_role",
      "jump": "jdoe@bastion.example.org"
    }
  }
}
```

`jump` alone decides the route, so a second route needs a second vault. Where Vault is only reachable through the jump host, sign with `cash sign --vault prod-jump --ca ssh_ca_management`. Both vaults share key files, because their CAs have the same mount paths. In `role`, `{mount}` stands for the mount path, so one setting names the role on every mount.

Each vault flag has a key of the same name, with `_` for `-`, and the flag overrides the key for one run. `key_dir` sits at the top level, beside `vaults`. An unknown key is an error that names it. A leading `~` in a path is your home directory, on Windows too. cash adds `known_cas` to each vault it reaches, to tell which CA signed a certificate without connecting.

`cash save` writes favourites to `favourites.json`. A favourite needs `name`, `vault` and `ca`, and `cash save` also records the role and principal it signed with.

A key pair goes in `key_dir`, which defaults to `~/.ssh`. It is named after the CA's mount path, with each `/` as `_`. cash reuses an existing key whatever its type. A new key is ed25519 with no passphrase, since it is useless without a certificate that expires within hours. Every file is readable by you alone, and a failed sign leaves the old key and certificate untouched. The Vault token stays in memory.

### When the jump host cannot resolve Vault

cash connects to the host in `address`, and through a jump host it is the jump host that looks the name up. If it cannot, as with split DNS, give the address as an IP that the jump host can reach. Then put the name on Vault's certificate in `tls_server_name`:

```json
"prod-jump": {
  "address": "https://10.0.0.10",
  "tls_server_name": "vault.example.org",
  "auth_method": "ldap",
  "auth_username": "jdoe",
  "jump": "jdoe@bastion.example.org"
}
```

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
