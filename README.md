# limen.sh

`limen.sh` is a standalone encrypted Git wrapper. The `limen-git` command forwards to `limen.sh` and encrypts `push` and `pull` by default.

- Encrypts the whole repository locally before anything is sent.
- A normal Git remote (GitHub over SSH/HTTPS, etc.) stores the repository as one orphan commit containing a randomly named encrypted `.dat` file. Blobs over 50 MB are split into `.dat.0000`, `.dat.0001`, ... chunks.
- A `limen::` remote stores the repository as one encrypted file, sent to a filesystem path or over `scp`.
- Any machine with the same key can push and pull the encrypted remote.
- Other Git commands pass through to normal `git`. Use `limen-git push --plain ...` or `limen-git pull --plain ...` for normal unencrypted push/pull.

## Install

From the directory containing `limen.sh` and `setup.sh`:

```sh
./setup.sh
```

On Arch Linux it installs missing `python`, `git`, `openssh` and `openssl` packages with `pacman`. It then installs:

- `~/.local/bin/limen.sh`
- `~/.local/bin/limen-git` (forwards to `limen.sh`)
- `~/.local/bin/git-limen` (symlink to `limen-git`)

It also adds `~/.local/bin` to your shell `PATH` and runs `limen-git --onboard` to create a key. Run it as your normal user, not as root.

Requirements: `python3`, `git`, OpenSSL `libcrypto`, and `scp` for `limen::` SSH remotes.

## Quick start

```sh
limen-git --onboard
limen-git remote add origin git@github.com:user/repo.git
limen-git push origin
limen-git pull origin
```

Restore a repository on another machine:

```sh
limen-git clone git@github.com:user/repo.git
```

`limen-git clone` checks whether the remote is a limen vault and decrypts it with the loaded key. Normal repositories fall back to plain `git clone`. Use `--plain` to force plain `git clone`.

### Sharing the key

```sh
limen-git --export ~/limen-key.export
limen-git --load ~/limen-key.export
```

`--export` asks for a passphrase twice and writes a passphrase-protected key file. `--load` imports it on another machine.

The local key is stored at `~/.config/limen-git/key` with mode `0600` (override with `LIMEN_GIT_CONFIG_DIR`). A new key is created automatically on first push or export if none exists.

### File remotes

```sh
limen-git remote add sync limen::user@host:/srv/vault/repo.blob
limen-git remote add local limen::/tmp/repo.blob
limen-git push sync
limen-git pull sync
```

## Commands

| Command | Description |
| --- | --- |
| `limen-git push [REMOTE]` | Encrypt and push the repository |
| `limen-git pull [REMOTE]` | Download, verify, decrypt and apply the repository |
| `limen-git clone <REPO> [DIR]` | Clone a vault, or fall back to normal `git clone` |
| `limen-git --onboard` | Create the local encryption key |
| `limen-git --status` | Show key path and fingerprint |
| `limen-git --export [FILE]` | Export the key, protected by a passphrase |
| `limen-git --load FILE` | Import an exported key |
| `limen-git --regen` | Replace the local key with a new random one |
| `limen-git --plain ...` | Run normal unencrypted `push`/`pull`/`clone` |

`push` and `pull` accept only `[REMOTE]`. Commit changes before pushing; uncommitted and untracked files are not sent.

## Crypto

- Master key: 32 random bytes.
- Cipher: AES-256-CTR with a random 16-byte nonce.
- Authentication: HMAC-SHA256 (encrypt-then-MAC, 32-byte tag).
- Stored blob: `nonce || ciphertext || HMAC tag`.
- Key export: PBKDF2-HMAC-SHA256 (600000 iterations) wrapping the master key.
- Cryptography uses OpenSSL `libcrypto`; the script runs on Python 3.

## Notes

- Pushing to a normal Git remote replaces its default branch with the encrypted vault commit. Use a dedicated repository for encrypted vaults, or `--plain` for normal Git history.
- `LIMEN_GIT_PASSPHRASE` supplies the export/load passphrase non-interactively.
- Anyone with the master key, or the exported key file plus its passphrase, can decrypt the data.
