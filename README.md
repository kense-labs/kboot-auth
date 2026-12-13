# kboot-auth

Part of [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack DDD web framework for the [K programming language](https://github.com/kense-labs/klang) (inspired by Laravel for Rust).

## Overview

- **Module**: `kboot_auth` (`kboot_auth.k`)
- **Description**: Pure-K cryptography & security for KBoot: SHA-256, precomputed-midstate HMAC/PBKDF2-SHA256, constant-time comparison, Base64URL, fast-path HS256 JWT, OAuth 2.1 PKCE S256, signed cookies, and DDD Resource Access Policy Gate.

## Development & Testing

This repository is mounted as a Git submodule at `packages/kboot-auth` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-auth
k test --locked
```

## License

MIT © Kense Labs
