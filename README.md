[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/tungviperls-rgb/log-secret-redactor-v3/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/tungviperls-rgb/log-secret-redactor-v3/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

# Fastest Log Secret Redactor: Mask PII & Keys

Node entry that redacts log files byte-for-byte in three ordered passes:
API keys `(sk|pk|mfk)_[A-Za-z0-9_-]{12,}` become `[KEY]`, email addresses
become `[EMAIL]`, and 16-digit card numbers (optional `-`/space group
separators, word boundaries) become `[CARD]`.

Implementation (`main.mjs`, with `main.ts` as the entrypoint shim) works on
raw buffers: token and email passes anchor on native `Buffer.indexOf`
searches for `_` and `@` with linear-time expansion around each candidate,
and the card pass uses a SWAR scan over 32-bit words to find 4-digit groups.
Untouched spans are copied into one preallocated output buffer.

Reads `/input/<id>.in` and writes `/output/<id>.out` (directories overridable
via `MAKEFUN_INPUT_DIR` / `MAKEFUN_OUTPUT_DIR`); with no input directory it
transforms stdin to stdout.

Bounty: https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f
