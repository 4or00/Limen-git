#!/usr/bin/env sh
exec python3 - "$@" <<'LIMEN_PY'
import ctypes
import ctypes.util
import getpass
import hashlib
import hmac
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

VERSION = "1.3.0"
KEY_LEN = 32
NONCE_LEN = 16
TAG_LEN = 32
VAULT_CHUNK_SIZE = 50 * 1024 * 1024
KEY_MAGIC = b"LIMENKEY1"
KEY_ITERATIONS = 600000
ENV_CONFIG_DIR = "LIMEN_GIT_CONFIG_DIR"
ENV_PASSPHRASE = "LIMEN_GIT_PASSPHRASE"
ENV_GIT = "LIMEN_GIT_GIT"


class LimenError(Exception):
    pass


def config_dir():
    override = os.environ.get(ENV_CONFIG_DIR)
    if override:
        return Path(override).expanduser()
    return Path.home() / ".config" / "limen-git"


def key_file():
    return config_dir() / "key"


def fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:16]


def save_key(key):
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    tmp = d / ("key.tmp." + secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(key)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, key_file())
        os.chmod(key_file(), 0o600)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def load_key(create=False):
    p = key_file()
    if p.exists():
        data = p.read_bytes()
        if len(data) != KEY_LEN:
            raise LimenError(f"key file {p} is invalid (expected {KEY_LEN} bytes)")
        return data
    if not create:
        return None
    key = secrets.token_bytes(KEY_LEN)
    save_key(key)
    print(f"No encryption key found. Created a new key at {p}")
    print(f"Key fingerprint: {fingerprint(key)}")
    print("Share it with 'limen-git --export FILE' and import it with 'limen-git --load FILE'.")
    return key


def read_passphrase(confirm=False):
    env = os.environ.get(ENV_PASSPHRASE)
    if env is not None:
        if not env:
            raise LimenError("passphrase must not be empty")
        return env
    try:
        first = getpass.getpass("Passphrase: ")
    except (EOFError, KeyboardInterrupt):
        raise LimenError("passphrase entry aborted")
    if not first:
        raise LimenError("passphrase must not be empty")
    if confirm:
        try:
            second = getpass.getpass("Confirm passphrase: ")
        except (EOFError, KeyboardInterrupt):
            raise LimenError("passphrase entry aborted")
        if first != second:
            raise LimenError("passphrases do not match")
    return first


_LIBCRYPTO = None


def libcrypto():
    global _LIBCRYPTO
    if _LIBCRYPTO is not None:
        return _LIBCRYPTO
    candidates = []
    found = ctypes.util.find_library("crypto")
    if found:
        candidates.append(found)
    candidates.extend(["libcrypto.so.3", "libcrypto.so", "libcrypto.dylib"])
    lib = None
    last_error = None
    for candidate in candidates:
        try:
            lib = ctypes.CDLL(candidate)
            break
        except OSError as e:
            last_error = e
    if lib is None:
        raise LimenError(f"OpenSSL libcrypto library not found: {last_error}")
    void_p = ctypes.c_void_p
    char_p = ctypes.c_char_p
    int_p = ctypes.POINTER(ctypes.c_int)
    lib.EVP_CIPHER_CTX_new.restype = void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [void_p]
    lib.EVP_aes_256_ctr.restype = void_p
    for name in ("EVP_EncryptInit_ex", "EVP_DecryptInit_ex"):
        fn = getattr(lib, name)
        fn.argtypes = [void_p, void_p, void_p, char_p, char_p]
        fn.restype = ctypes.c_int
    for name in ("EVP_EncryptUpdate", "EVP_DecryptUpdate"):
        fn = getattr(lib, name)
        fn.argtypes = [void_p, char_p, int_p, char_p, ctypes.c_int]
        fn.restype = ctypes.c_int
    for name in ("EVP_EncryptFinal_ex", "EVP_DecryptFinal_ex"):
        fn = getattr(lib, name)
        fn.argtypes = [void_p, char_p, int_p]
        fn.restype = ctypes.c_int
    _LIBCRYPTO = lib
    return lib


def ctr_stream(chunks, write, key, iv, decrypt=False):
    lib = libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise LimenError("could not allocate OpenSSL cipher context")
    try:
        if decrypt:
            init_fn = lib.EVP_DecryptInit_ex
            update_fn = lib.EVP_DecryptUpdate
            final_fn = lib.EVP_DecryptFinal_ex
        else:
            init_fn = lib.EVP_EncryptInit_ex
            update_fn = lib.EVP_EncryptUpdate
            final_fn = lib.EVP_EncryptFinal_ex
        if init_fn(ctx, lib.EVP_aes_256_ctr(), None, key, iv) != 1:
            raise LimenError("OpenSSL AES-256-CTR init failed")
        out = ctypes.create_string_buffer(1024 * 1024 + 32)
        for chunk in chunks:
            if not chunk:
                continue
            offset = 0
            while offset < len(chunk):
                part = chunk[offset:offset + 1024 * 1024]
                offset += len(part)
                n = ctypes.c_int(0)
                if update_fn(ctx, out, ctypes.byref(n), part, len(part)) != 1:
                    raise LimenError("OpenSSL AES-256-CTR update failed")
                if n.value:
                    write(out.raw[:n.value])
        n = ctypes.c_int(0)
        if final_fn(ctx, out, ctypes.byref(n)) != 1:
            raise LimenError("OpenSSL AES-256-CTR final failed")
        if n.value:
            write(out.raw[:n.value])
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def file_chunks(fh):
    while True:
        chunk = fh.read(1024 * 1024)
        if not chunk:
            break
        yield chunk


def aes_ctr_bytes(data, key, iv, decrypt=False):
    parts = []
    ctr_stream([data], parts.append, key, iv, decrypt)
    return b"".join(parts)


def blob_subkeys(master_key):
    enc_key = hmac.new(master_key, b"limen-git/blob/aes-ctr/v1", hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"limen-git/blob/hmac-sha256/v1", hashlib.sha256).digest()
    return enc_key, mac_key


def encrypt_file(src_path, dst_path, master_key):
    enc_key, mac_key = blob_subkeys(master_key)
    nonce = secrets.token_bytes(NONCE_LEN)
    with open(src_path, "rb") as src:
        with open(dst_path, "wb") as dst:
            dst.write(nonce)
            ctr_stream(file_chunks(src), dst.write, enc_key, nonce)
    h = hmac.new(mac_key, nonce, hashlib.sha256)
    with open(dst_path, "rb") as f:
        f.seek(NONCE_LEN)
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    with open(dst_path, "ab") as f:
        f.write(h.digest())
    os.chmod(dst_path, 0o600)


def decrypt_file(src_path, dst_path, master_key):
    enc_key, mac_key = blob_subkeys(master_key)
    size = os.path.getsize(src_path)
    if size < NONCE_LEN + TAG_LEN:
        raise LimenError("encrypted file is too small or corrupt")
    plain_len = size - NONCE_LEN - TAG_LEN
    with open(src_path, "rb") as f:
        nonce = f.read(NONCE_LEN)
        h = hmac.new(mac_key, nonce, hashlib.sha256)
        remaining = plain_len
        while remaining > 0:
            chunk = f.read(min(1024 * 1024, remaining))
            if not chunk:
                raise LimenError("encrypted file is truncated or corrupt")
            h.update(chunk)
            remaining -= len(chunk)
        tag = f.read(TAG_LEN)
        if len(tag) != TAG_LEN:
            raise LimenError("encrypted file is truncated or corrupt")
        if not hmac.compare_digest(tag, h.digest()):
            raise LimenError("decryption failed: wrong key or corrupted file")
    with open(src_path, "rb") as src:
        src.seek(NONCE_LEN)
        with open(dst_path, "wb") as dst:
            ctr_stream(file_chunks(src), dst.write, enc_key, nonce, decrypt=True)
    os.truncate(dst_path, plain_len)
    os.chmod(dst_path, 0o600)


def write_private(path, data):
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp." + secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def cmd_onboard():
    existing = load_key()
    if existing is not None:
        print(f"Already onboarded. Key: {key_file()}")
        print(f"Key fingerprint: {fingerprint(existing)}")
        return 0
    load_key(create=True)
    return 0


def cmd_status():
    existing = load_key()
    if existing is None:
        print("Onboarded: no")
        print(f"Key path: {key_file()}")
        return 1
    print("Onboarded: yes")
    print(f"Key path: {key_file()}")
    print(f"Key fingerprint: {fingerprint(existing)}")
    return 0


def cmd_regen():
    old = load_key()
    new = secrets.token_bytes(KEY_LEN)
    save_key(new)
    print(f"Regenerated encryption key at {key_file()}")
    if old is not None:
        print(f"Previous fingerprint: {fingerprint(old)}")
    print(f"New fingerprint: {fingerprint(new)}")
    print("Use 'limen-git --load FILE' to restore a previous key if needed.")
    return 0


def cmd_export(args):
    if len(args) > 1:
        raise LimenError("usage: limen-git --export [FILE]")
    key = load_key(create=True)
    out = Path(args[0]).expanduser() if args else Path.cwd() / "limen-git-key.export"
    passphrase = read_passphrase(confirm=True)
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(NONCE_LEN)
    dk = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, KEY_ITERATIONS, dklen=64
    )
    enc_key, mac_key = dk[:32], dk[32:]
    cipher = aes_ctr_bytes(key, enc_key, iv)
    header = KEY_MAGIC + KEY_ITERATIONS.to_bytes(4, "big") + salt + iv
    tag = hmac.new(mac_key, header + cipher, hashlib.sha256).digest()
    write_private(out, header + cipher + tag)
    print(f"Exported key {fingerprint(key)} to {out}")
    return 0


def cmd_load(args):
    if len(args) != 1:
        raise LimenError("usage: limen-git --load FILE")
    path = Path(args[0]).expanduser()
    if not path.is_file():
        raise LimenError(f"key file not found: {path}")
    data = path.read_bytes()
    min_len = len(KEY_MAGIC) + 4 + 16 + NONCE_LEN + KEY_LEN + TAG_LEN
    if len(data) != min_len or not data.startswith(KEY_MAGIC):
        raise LimenError(f"invalid exported key file: {path}")
    off = len(KEY_MAGIC)
    iterations = int.from_bytes(data[off:off + 4], "big")
    off += 4
    if iterations < 1 or iterations > 10000000:
        raise LimenError("invalid exported key file: bad KDF iteration count")
    salt = data[off:off + 16]
    off += 16
    iv = data[off:off + NONCE_LEN]
    off += NONCE_LEN
    cipher = data[off:off + KEY_LEN]
    off += KEY_LEN
    tag = data[off:off + TAG_LEN]
    passphrase = read_passphrase(confirm=False)
    dk = hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, iterations, dklen=64
    )
    enc_key, mac_key = dk[:32], dk[32:]
    expected = hmac.new(mac_key, data[:-TAG_LEN], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise LimenError("failed to unlock key file: wrong passphrase or corrupted file")
    plain = aes_ctr_bytes(cipher, enc_key, iv, decrypt=True)
    if len(plain) != KEY_LEN:
        raise LimenError("failed to unlock key file: bad key length")
    old = load_key()
    old_fp = fingerprint(old) if old is not None else None
    save_key(plain)
    print(f"Loaded key {fingerprint(plain)} from {path}")
    if old_fp is not None and old_fp != fingerprint(plain):
        print(f"Replaced previous key {old_fp}")
    return 0


def git_bin():
    return os.environ.get(ENV_GIT) or "git"


def run_git(args, check=True, input_text=None, env=None):
    try:
        proc = subprocess.run(
            [git_bin()] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            input=input_text,
            env=env,
        )
    except FileNotFoundError:
        raise LimenError("git not found in PATH")
    if check and proc.returncode != 0:
        msg = proc.stderr.strip() or proc.stdout.strip()
        raise LimenError(f"git {' '.join(args)} failed: {msg}")
    return proc


def repo_has_head():
    return run_git(["rev-parse", "--verify", "--quiet", "HEAD"], check=False).returncode == 0


def current_branch():
    proc = run_git(["symbolic-ref", "--quiet", "--short", "HEAD"], check=False)
    if proc.returncode != 0:
        return None
    name = proc.stdout.strip()
    return name or None


def default_remote():
    branch = current_branch()
    if branch:
        proc = run_git(["config", "--get", f"branch.{branch}.remote"], check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    return "origin"


def parse_limen_url(url):
    for prefix in ("limen::", "limen://"):
        if url.startswith(prefix):
            target = url[len(prefix):]
            if not target:
                raise LimenError(f"invalid limen remote URL: {url}")
            return target
    return None


def git_remote_url(remote):
    proc = run_git(["remote", "get-url", remote], check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def git_config_get(key):
    proc = run_git(["config", "--get", key], check=False)
    if proc.returncode != 0:
        return None
    value = proc.stdout.strip()
    return value or None


def resolve_remote(command, args):
    if len(args) > 1:
        raise LimenError(
            f"encrypted {command} accepts only [REMOTE]; use '--plain' for normal Git arguments"
        )
    if args:
        remote = args[0]
        if remote.startswith("-"):
            raise LimenError(
                f"encrypted {command} does not accept options; use '--plain' for normal Git arguments"
            )
    else:
        remote = default_remote()
    target = parse_limen_url(remote)
    if target is not None:
        return ("file", target)
    url = git_remote_url(remote)
    if url is None:
        if not args:
            raise LimenError(f"no remote specified and no '{remote}' remote configured")
        url = remote
    else:
        file_target = parse_limen_url(url)
        if file_target is not None:
            return ("file", file_target)
    return ("git", url)


def looks_local(target):
    if target.startswith(("/", "./", "../", "~")):
        return True
    return ":" not in target


def transfer_upload(local_path, target):
    if looks_local(target):
        dest = Path(target).expanduser()
        if not dest.parent.exists():
            raise LimenError(f"remote directory does not exist: {dest.parent}")
        tmp = dest.with_name(dest.name + ".tmp-" + secrets.token_hex(4))
        try:
            shutil.copyfile(local_path, tmp)
            os.chmod(tmp, 0o600)
            os.replace(tmp, dest)
        except OSError as e:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise LimenError(f"local upload failed: {e}")
        return
    if target.startswith("-"):
        raise LimenError("invalid remote target")
    try:
        proc = subprocess.run(
            ["scp", "-q", str(local_path), target],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError:
        raise LimenError("scp not found in PATH")
    if proc.returncode != 0:
        raise LimenError("scp upload failed: " + (proc.stderr.strip() or "unknown error"))


def transfer_download(target, local_path):
    if looks_local(target):
        src = Path(target).expanduser()
        if not src.is_file():
            raise LimenError(f"remote encrypted file not found: {src}")
        try:
            shutil.copyfile(src, local_path)
            os.chmod(local_path, 0o600)
        except OSError as e:
            raise LimenError(f"local download failed: {e}")
        return
    if target.startswith("-"):
        raise LimenError("invalid remote target")
    try:
        proc = subprocess.run(
            ["scp", "-q", target, str(local_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError:
        raise LimenError("scp not found in PATH")
    if proc.returncode != 0:
        raise LimenError("scp download failed: " + (proc.stderr.strip() or "unknown error"))


def make_encrypted_blob(td, key):
    bundle = td / "repo.bundle"
    blob = td / "payload"
    run_git(["bundle", "create", str(bundle), "HEAD", "--branches", "--tags"])
    encrypt_file(bundle, blob, key)
    return blob


def git_identity_env():
    name = git_config_get("user.name")
    email = git_config_get("user.email")
    if not name or not email:
        raise LimenError("git user.name and user.email must be configured")
    env = os.environ.copy()
    env["GIT_AUTHOR_NAME"] = name
    env["GIT_COMMITTER_NAME"] = name
    env["GIT_AUTHOR_EMAIL"] = email
    env["GIT_COMMITTER_EMAIL"] = email
    return env


def ls_remote_head(url):
    proc = run_git(["ls-remote", "--symref", url, "HEAD"], check=False)
    if proc.returncode != 0:
        msg = proc.stderr.strip() or proc.stdout.strip()
        raise LimenError(f"cannot access git remote {url}: {msg}")
    branch = None
    oid = None
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("ref:"):
            parts = line[4:].strip().split()
            if parts and parts[0].startswith("refs/heads/"):
                branch = parts[0][len("refs/heads/"):]
        else:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "HEAD":
                candidate = parts[0]
                if len(candidate) >= 40 and all(c in "0123456789abcdef" for c in candidate):
                    oid = candidate
    if branch and oid:
        return branch, oid
    heads_proc = run_git(["ls-remote", "--heads", url], check=False)
    if heads_proc.returncode != 0:
        msg = heads_proc.stderr.strip() or heads_proc.stdout.strip()
        raise LimenError(f"cannot access git remote {url}: {msg}")
    heads = []
    for line in heads_proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("refs/heads/"):
            heads.append((parts[1][len("refs/heads/"):], parts[0]))
    if len(heads) == 1:
        return heads[0]
    return branch, oid


def vault_blob_entries(entries):
    if not entries:
        return None
    if any(kind != "blob" for _, kind, _, _ in entries):
        return None
    if len(entries) == 1 and is_vault_filename(entries[0][3]):
        return [(entries[0][3], entries[0][2])]
    bases = set()
    indexed = []
    for _, kind, oid, name in entries:
        parsed = parse_vault_chunk_name(name)
        if parsed is None:
            return None
        bases.add(parsed[0])
        indexed.append((parsed[1], name, oid))
    if len(bases) != 1:
        return None
    indexed.sort()
    if [i for i, _, _ in indexed] != list(range(len(indexed))):
        return None
    return [(name, oid) for _, name, oid in indexed]


def write_git_vault(url, blob_path, filename):
    branch, old_oid = ls_remote_head(url)
    if not branch:
        branch = current_branch() or "main"
    size = os.path.getsize(blob_path)
    parts = []
    if size <= VAULT_CHUNK_SIZE:
        parts.append((filename, blob_path))
    else:
        index = 0
        with open(blob_path, "rb") as src:
            while True:
                chunk = src.read(VAULT_CHUNK_SIZE)
                if not chunk:
                    break
                chunk_path = blob_path.with_name(blob_path.name + f".{index:04d}")
                with open(chunk_path, "wb") as dst:
                    dst.write(chunk)
                parts.append((f"{filename}.{index:04d}", chunk_path))
                index += 1
    with tempfile.TemporaryDirectory(prefix="limen-git.vault.") as td:
        vault = Path(td) / "vault.git"
        run_git(["init", "--bare", "-q", str(vault)])
        tree_lines = []
        for name, path in parts:
            blob_oid = run_git(
                ["--git-dir", str(vault), "hash-object", "-w", "--", str(path)]
            ).stdout.strip()
            tree_lines.append(f"100644 blob {blob_oid}\t{name}\n")
        tree_input = "".join(tree_lines)
        tree_oid = run_git(
            ["--git-dir", str(vault), "mktree"], input_text=tree_input
        ).stdout.strip()
        commit_oid = run_git(
            ["--git-dir", str(vault), "commit-tree", tree_oid, "-m", "Update"],
            env=git_identity_env(),
        ).stdout.strip()
        push_cmd = ["--git-dir", str(vault), "push", "-q"]
        if old_oid:
            push_cmd.append(f"--force-with-lease=refs/heads/{branch}:{old_oid}")
        push_cmd.extend([url, f"{commit_oid}:refs/heads/{branch}"])
        run_git(push_cmd)
    return branch


def read_git_vault(url, out_path):
    branch, oid = ls_remote_head(url)
    if not branch or not oid:
        raise LimenError(f"remote {url} does not contain a limen-git vault branch")
    with tempfile.TemporaryDirectory(prefix="limen-git.vault.") as td:
        vault = Path(td) / "vault.git"
        run_git(["init", "--bare", "-q", str(vault)])
        run_git(
            [
                "--git-dir",
                str(vault),
                "fetch",
                "-q",
                "--no-tags",
                url,
                f"+refs/heads/{branch}:refs/heads/vault",
            ]
        )
        out = run_git(["--git-dir", str(vault), "ls-tree", "-r", "-z", "vault"]).stdout
        entries = []
        for record in out.split("\0"):
            if not record:
                continue
            meta, name = record.split("\t", 1)
            mode, kind, blob_oid = meta.split(" ", 2)
            entries.append((mode, kind, blob_oid, name))
        parts = vault_blob_entries(entries)
        if not parts:
            raise LimenError("remote vault must contain encrypted blob file(s)")
        filename = parts[0][0]
        try:
            with open(out_path, "wb") as out_file:
                for _, blob_oid in parts:
                    proc = subprocess.run(
                        [git_bin(), "--git-dir", str(vault), "cat-file", "blob", blob_oid],
                        stdout=out_file,
                        stderr=subprocess.PIPE,
                    )
                    if proc.returncode != 0:
                        msg = proc.stderr.decode("utf-8", "replace").strip()
                        raise LimenError(f"could not extract remote encrypted blob: {msg}")
        except FileNotFoundError:
            raise LimenError("git not found in PATH")
        os.chmod(out_path, 0o600)
    return branch, filename


def do_push_file(target):
    if not repo_has_head():
        raise LimenError("repository has no commits to push")
    key = load_key(create=True)
    with tempfile.TemporaryDirectory(prefix="limen-git.") as td:
        td = Path(td)
        blob = make_encrypted_blob(td, key)
        size = blob.stat().st_size
        transfer_upload(blob, target)
    print(f"Encrypted {size} bytes with key {fingerprint(key)} and sent to {target}")
    return 0


def do_push_git(url):
    if not repo_has_head():
        raise LimenError("repository has no commits to push")
    key = load_key(create=True)
    filename = secrets.token_hex(16) + ".dat"
    with tempfile.TemporaryDirectory(prefix="limen-git.") as td:
        td = Path(td)
        blob = make_encrypted_blob(td, key)
        size = blob.stat().st_size
        branch = write_git_vault(url, blob, filename)
    print(
        f"Encrypted {size} bytes with key {fingerprint(key)} and pushed to {url} "
        f"(branch {branch}, file {filename})"
    )
    return 0


def list_heads(bundle):
    refs = {}
    out = run_git(["bundle", "list-heads", str(bundle)]).stdout
    for line in out.splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2:
            refs[parts[1].strip()] = parts[0].strip()
    return refs


def rev_parse(ref):
    proc = run_git(["rev-parse", "--verify", "--quiet", ref], check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def is_ancestor(old, new):
    proc = run_git(["merge-base", "--is-ancestor", old, new], check=False)
    return proc.returncode == 0


def apply_bundle(bundle, refs):
    heads = {}
    tags = {}
    head_oid = None
    for ref, oid in refs.items():
        if ref.startswith("refs/heads/"):
            heads[ref[len("refs/heads/"):]] = oid
        elif ref.startswith("refs/tags/"):
            tags[ref[len("refs/tags/"):]] = oid
        elif ref == "HEAD":
            head_oid = oid
    if not heads and not tags and head_oid is None:
        raise LimenError("bundle contains no refs")
    refspecs = []
    if heads:
        refspecs.append("+refs/heads/*:refs/remotes/limen/*")
    if tags:
        refspecs.append("+refs/tags/*:refs/tags/*")
    if not refspecs and head_oid is not None:
        refspecs.append("+HEAD:refs/remotes/limen/HEAD")
    run_git(["fetch", "--no-tags", str(bundle)] + refspecs)
    if heads:
        out = run_git(
            ["for-each-ref", "--format=%(refname)", "refs/remotes/limen/"]
        ).stdout
        for ref in out.splitlines():
            name = ref[len("refs/remotes/limen/"):] if ref.startswith("refs/remotes/limen/") else None
            if name and name not in heads:
                run_git(["update-ref", "-d", ref.strip()], check=False)
    cur = current_branch()
    if not repo_has_head():
        branch = None
        if cur and cur in heads:
            branch = cur
        elif head_oid is not None:
            matches = [b for b, o in heads.items() if o == head_oid]
            if cur in matches:
                branch = cur
            elif matches:
                branch = matches[0]
        if branch is None and len(heads) == 1:
            branch = next(iter(heads))
        if branch is None:
            print("Fetched encrypted bundle into refs/remotes/limen/*")
            print("Could not choose a branch to check out automatically.")
            return
        run_git(["checkout", "-B", branch, f"refs/remotes/limen/{branch}"])
        print(f"Checked out {branch} from encrypted bundle")
        return
    notes = []
    for branch, oid in sorted(heads.items()):
        ref = f"refs/heads/{branch}"
        old = rev_parse(ref)
        if old is None:
            continue
        if old == oid:
            continue
        if is_ancestor(old, oid):
            if cur == branch:
                proc = run_git(["merge", "--ff-only", oid], check=False)
                if proc.returncode != 0:
                    msg = proc.stderr.strip() or proc.stdout.strip()
                    notes.append(f"{branch}: could not fast-forward working tree: {msg}")
                else:
                    notes.append(f"{branch}: fast-forwarded")
            else:
                proc = run_git(["update-ref", ref, oid, old], check=False)
                if proc.returncode != 0:
                    msg = proc.stderr.strip() or proc.stdout.strip()
                    notes.append(f"{branch}: could not update: {msg}")
                else:
                    notes.append(f"{branch}: fast-forwarded")
        elif is_ancestor(oid, old):
            notes.append(f"{branch}: local branch is ahead of remote")
        else:
            notes.append(
                f"{branch}: diverged from remote, merge refs/remotes/limen/{branch} manually"
            )
    for note in notes:
        print(note)
    if not notes and cur and cur not in heads:
        print(f"Fetched encrypted bundle; current branch {cur} is not in the remote")


def require_key():
    key = load_key(create=False)
    if key is None:
        raise LimenError(
            "no encryption key found; run 'limen-git --onboard' for a new setup "
            "or 'limen-git --load FILE' to import an existing key"
        )
    return key


def decrypt_and_apply(blob, key, td):
    bundle = td / "repo.bundle"
    decrypt_file(blob, bundle, key)
    refs = list_heads(bundle)
    apply_bundle(bundle, refs)


def do_pull_file(target):
    key = require_key()
    with tempfile.TemporaryDirectory(prefix="limen-git.") as td:
        td = Path(td)
        blob = td / "payload"
        transfer_download(target, blob)
        decrypt_and_apply(blob, key, td)
    print(f"Decrypted and fetched from {target} with key {fingerprint(key)}")
    return 0


def do_pull_git(url):
    key = require_key()
    with tempfile.TemporaryDirectory(prefix="limen-git.") as td:
        td = Path(td)
        blob = td / "payload"
        branch, filename = read_git_vault(url, blob)
        decrypt_and_apply(blob, key, td)
    print(
        f"Decrypted and fetched from {url} branch {branch} (file {filename}) "
        f"with key {fingerprint(key)}"
    )
    return 0


def is_vault_filename(name):
    if len(name) != 36 or not name.endswith(".dat"):
        return False
    return all(c in "0123456789abcdef" for c in name[:-4])


def parse_vault_chunk_name(name):
    base, sep, suffix = name.rpartition(".")
    if not sep or not is_vault_filename(base):
        return None
    if len(suffix) != 4 or not suffix.isdigit():
        return None
    return base, int(suffix)


def is_git_vault(url):
    try:
        branch, oid = ls_remote_head(url)
    except LimenError:
        return False
    if not branch or not oid:
        return False
    try:
        with tempfile.TemporaryDirectory(prefix="limen-git.detect.") as td:
            vault = Path(td) / "vault.git"
            run_git(["init", "--bare", "-q", str(vault)])
            proc = run_git(
                [
                    "--git-dir",
                    str(vault),
                    "fetch",
                    "-q",
                    "--no-tags",
                    "--depth",
                    "1",
                    url,
                    f"+refs/heads/{branch}:refs/heads/vault",
                ],
                check=False,
            )
            if proc.returncode != 0:
                return False
            out = run_git(["--git-dir", str(vault), "ls-tree", "-z", "vault"]).stdout
            entries = []
            for record in out.split("\0"):
                if not record:
                    continue
                meta, name = record.split("\t", 1)
                mode, kind, blob_oid = meta.split(" ", 2)
                entries.append((mode, kind, blob_oid, name))
            return vault_blob_entries(entries) is not None
    except LimenError:
        return False


def default_clone_dir(source):
    target = parse_limen_url(source) or source
    target = target.rstrip("/")
    if "/" in target:
        base = target.rsplit("/", 1)[1]
    elif ":" in target:
        base = target.rsplit(":", 1)[1]
    else:
        base = target
    if base.endswith(".git"):
        base = base[:-4]
    return base or "repo"


def prepare_clone_dest(dest):
    if dest.exists():
        if not dest.is_dir():
            raise LimenError(f"destination path '{dest}' already exists and is not a directory")
        if any(dest.iterdir()):
            raise LimenError(f"destination path '{dest}' already exists and is not empty")
    else:
        try:
            dest.mkdir(parents=True)
        except OSError as e:
            raise LimenError(f"cannot create destination directory '{dest}': {e}")


def do_clone_vault(source, mode, target, dest):
    key = require_key()
    with tempfile.TemporaryDirectory(prefix="limen-git.") as td:
        td = Path(td)
        blob = td / "payload"
        bundle = td / "repo.bundle"
        if mode == "file":
            transfer_download(target, blob)
            label = source
        else:
            read_git_vault(target, blob)
            label = target
        decrypt_file(blob, bundle, key)
        refs = list_heads(bundle)
        init_args = ["init", "-q"]
        if any(len(oid) == 64 for oid in refs.values()):
            init_args.append("--object-format=sha256")
        existed = dest.exists()
        prepare_clone_dest(dest)
        old_cwd = os.getcwd()
        try:
            os.chdir(dest)
            run_git(init_args)
            run_git(["remote", "add", "origin", source])
            apply_bundle(bundle, refs)
        except Exception:
            try:
                for child in dest.iterdir():
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child)
                    else:
                        child.unlink()
                if not existed:
                    dest.rmdir()
            except OSError:
                pass
            raise
        finally:
            os.chdir(old_cwd)
    print(f"Cloned encrypted vault from {label} into {dest} with key {fingerprint(key)}")
    return 0


def handle_clone(args):
    rest = args
    if rest and rest[0] == "--plain":
        os.execvp(git_bin(), [git_bin(), "clone"] + rest[1:])
    options = [a for a in rest if a.startswith("-")]
    positional = [a for a in rest if not a.startswith("-")]
    if any(o not in ("-q", "--quiet") for o in options) or not positional or len(positional) > 2:
        os.execvp(git_bin(), [git_bin(), "clone"] + rest)
    source = positional[0]
    dest_arg = positional[1] if len(positional) == 2 else None
    file_target = parse_limen_url(source)
    if file_target is not None:
        dest = Path(dest_arg).expanduser().resolve() if dest_arg else Path(default_clone_dir(source)).resolve()
        return do_clone_vault(source, "file", file_target, dest)
    if is_git_vault(source):
        dest = Path(dest_arg).expanduser().resolve() if dest_arg else Path(default_clone_dir(source)).resolve()
        return do_clone_vault(source, "git", source, dest)
    os.execvp(git_bin(), [git_bin(), "clone"] + rest)


HELP = """Usage: limen-git [git arguments...]

limen-git behaves like git, but push and pull are encrypted by default.

Limen commands:
  limen-git --onboard            Create a new local encryption key
  limen-git --regen              Replace the local key with a newly generated one
  limen-git --status             Show onboarding state and key fingerprint
  limen-git --export [FILE]      Export the key (passphrase protected)
  limen-git --load FILE          Import an exported key
  limen-git --version            Show limen-git version
  limen-git --help               Show this help

Clone:
  limen-git clone <repository> [<directory>]

limen-git clone detects whether the repository is a limen-git encrypted vault.
If it is, it decrypts it with the currently loaded key. If not, or if --plain
is given, it runs normal git clone.

Encrypted push and pull:
  limen-git remote add origin git@github.com:user/repo.git
  limen-git push origin
  limen-git pull origin

  limen-git remote add sync limen::user@host:/path/repo.blob
  limen-git push sync
  limen-git pull sync

A normal Git remote stores the whole repository as one commit containing one
randomly named encrypted blob file. A limen:: remote stores it as one encrypted
file sent over scp or a local filesystem path.

Use --plain to run a normal unencrypted git push or pull:
  limen-git push --plain origin main
  limen-git pull --plain origin main

Other Git commands are passed through to git unchanged.
"""


def main(argv):
    if argv and argv[0] in ("--help", "-h"):
        sys.stdout.write(HELP)
        return 0
    if argv and argv[0] == "--version":
        print(f"limen-git {VERSION}")
        return 0
    if argv and argv[0] == "--onboard":
        return cmd_onboard()
    if argv and argv[0] == "--regen":
        return cmd_regen()
    if argv and argv[0] == "--status":
        return cmd_status()
    if argv and argv[0] == "--export":
        return cmd_export(argv[1:])
    if argv and argv[0] == "--load":
        return cmd_load(argv[1:])
    if argv and argv[0] == "clone":
        return handle_clone(argv[1:])
    if argv and argv[0] in ("push", "pull"):
        command = argv[0]
        rest = argv[1:]
        if rest and rest[0] == "--plain":
            os.execvp(git_bin(), [git_bin(), command] + rest[1:])
        mode, target = resolve_remote(command, rest)
        if command == "push":
            if mode == "file":
                return do_push_file(target)
            return do_push_git(target)
        if mode == "file":
            return do_pull_file(target)
        return do_pull_git(target)
    os.execvp(git_bin(), [git_bin()] + argv)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except LimenError as e:
        sys.stderr.write(f"limen-git: error: {e}\n")
        sys.exit(1)
    except KeyboardInterrupt:
        sys.stderr.write("limen-git: interrupted\n")
        sys.exit(130)
LIMEN_PY
