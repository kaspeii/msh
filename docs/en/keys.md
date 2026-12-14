# Managing access

[msh](../../README.md)

```bash
msh h ls
msh h show prod
msh h u show prod
msh h u add prod deploy
msh h u default prod deploy
msh k ls
```

To set the initial default login when creating a host, use `msh h add prod server.example.com alice --default`. The `DEFAULT` column in `msh h ls` shows the login that `msh prod` will select automatically. `msh h show prod` includes the saved login names. `msh h u show prod` includes their key assignments. Use `msh h u rm prod deploy` to remove a saved login.

## Key IDs and rotation

Each pair is stored once under the full SHA-256 digest of its public key in hexadecimal. Use any unique prefix in commands. Substitute IDs from `msh k ls` for the examples below. `show`, `pub`, `passphrase` and `comment` accept an ID or account. A host alias selects its default or only login.

```bash
msh k ls
msh k show alice@prod
msh k pub alice@prod
msh k bind deploy@prod --from alice@prod
msh k regen alice@prod
msh k install alice@prod
msh h show prod
```

OpenSSH receives bound keys in order, primary first. `bind` appends a fallback. `unbind` removes only the selected account's binding. `regen` prepends a new primary and preserves all previous bindings even without registry records. Other accounts keep using their original keys. Long lists may exhaust a server's authentication attempts.

`msh k add --comment "Work"` and `msh k import PRIVATE PUBLIC` print the full ID of a new unbound pair. Duplicate imports are rejected. `msh k comment ID "Description"` changes only the comment in the public file. Use `msh k bind alice@prod --key ID` or pass `--key ID` when adding a host or login.

Verify the new pair with `msh h test alice@prod --key NEW_ID` before revoking the old one. Then supply the **old** ID below.

```bash
msh k revoke alice@prod --key a3f82e91
msh k unbind alice@prod --key a3f82e91
msh k installations a3f82e91
```

Without `--key`, `install`, `revoke`, `record`, `forget` and `unbind` select the primary key. Only `install` and `revoke` edit the remote file. `msh k sync alice@prod` reconciles records with `authorized_keys`. Use `msh k sync --all` for every account. `record` and `forget` change the local registry only. If a host alias has been reused, select an archive with `msh k forget alice@prod --key ID --endpoint '[old.example]:22'`.

`msh k rm ID` requires an unbound pair. With active installations, `--force` retains the public identity and endpoint for later revocation through the same account at its original address and port. List all records with `msh k installations`.

## Choosing the primary key

`msh k bind alice@prod --key ID --primary` puts a new or existing binding first. Use `msh k bind alice@prod --from root@backup --primary` to promote another account’s primary key. Other bindings keep their order. Remote authorizations stay unchanged.

In a terminal, `k ls` and `k installations` show unique prefixes. Redirecting or piping output prints full IDs. Store the full ID in scripts.

The registry tracks aliases separately. If two aliases point to the same account, run `msh k sync alice@prod` after making changes through the other alias. If SSH disconnects during a write or the saved target changes, verify the address and login before syncing. The remote write may already have succeeded.

**Profile upgrade.** Back up your profile first. Versions 1 and 2 can be read without writes. The first state transaction or `msh config repair` moves pairs to `keys/<sha256>/` and saves format 3. Older clients cannot read it. Current pairs come first, followed by registered older pairs. All others remain accessible by ID. Duplicate private copies stop migration for manual review. Replace key names and `KEY:N` in scripts with IDs or accounts. `k rename` and `--all-generations` have been removed.
