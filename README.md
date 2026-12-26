# ⏳ DeadVault

> A **dead-man's switch encrypted vault** — your secrets auto-release if you stop
> checking in.

Seal a secret, hand a *check-in token* to a trusted watchdog, and keep proving
you're alive. If you stop, the switch fires and the secret releases to whoever
holds the passphrase — your designated successor. No third-party server required.

## Why it's "bizarre"

- **Capability separation**: the check-in token extends the deadline but *cannot*
  decrypt the payload; only the passphrase can. You keep the passphrase, your
  watchdog gets only the token.
- **Policy-gated open**: `open` refuses to release before the deadline (unless
  `--force`), so the secret is genuinely locked until you stop checking in.
- Real crypto: **XChaCha20-Poly1305** AEAD + **Argon2id** KDF (OWASP params).

## Quick start

```bash
# Seal a secret; deadline = now + 7 days
echo "my last will & testament" > secret.txt
cargo run --release -- seal --payload secret.txt --passphrase 'correct horse' \
  --grace 7d --label "my will"

# Watchdog proves you're alive (only needs the token, not the passphrase)
cargo run --release -- checkin

# Check state
cargo run --release -- status

# Before the deadline, opening is refused…
cargo run --release -- open --passphrase 'correct horse'      # -> error

# …unless you force it
cargo run --release -- open --passphrase 'correct horse' --force

# After the deadline passes, it releases normally
cargo run --release -- open --passphrase 'correct horse'
```

Use `--grace 12h`, `--grace 30m`, `--grace 60` (bare seconds) etc.

## Threat model

- **Passphrase** → can read the secret at any time (`--force` for emergencies).
- **Check-in token** → can only extend the deadline (proof of life).
- **Deadline** → governs *when* the secret is authorized to release.
- Losing the passphrase = losing the secret (there is no recovery). Losing the
  token just means the switch fires on schedule.

## Security notes

- Pass the passphrase via `--passphrase` or the `DEADVAULT_PASSPHRASE` env var.
  Prefer the env var so the secret never lands in your shell history.
- `vault.json` is ciphertext-only (AEAD-tagged); `token.key` is a 32-byte secret —
  keep both out of version control (both are gitignored).

## License

[MIT](LICENSE)
