# silo

Servworks S3-compatible object storage server and CLI.

Built on the protocol-exact S3 server framework from [`rustfs/gateway`](https://github.com/rustfs/gateway) (Rings 0 & 1) and SIMD Reed-Solomon erasure coding from [`rustfs-erasure-codec`](https://github.com/rustfs/rustfs), while implementing 100% of identity, post-quantum authentication, RBAC, control-plane APIs, CLI UX, and NixOS packaging per [`UNIFIED_INTERFACES.md`](../UNIFIED_INTERFACES.md).

## Features

- **Single binary (`silo`)** covering server (`serve`), administration (`admin`), unified Servworks auth (`login`, `use`, `whoami`, `ssh-key`), S3 access key & STS credential management (`key`, `creds`), and object operations (`mb`, `rb`, `ls`, `cp`, `rm`, `stat`, `presign`, `bucket`).
- **Post-Quantum Auth & Transport**: `HS512` + `ML-DSA-65` (`fips204 = "0.4"`) compact JWS under `https://jwt.servworks.dev/v1`, `[auth.proxy]` trusted reverse-proxy headers, `--web` Kanidm/browser login, `--ssh` login (`servworks-login:silo`), and hybrid PQ `X25519MLKEM768` TLS 1.3 via `rustls` `aws-lc-rs`.
- **S3 Security Seam**: AES-256-GCM envelope-encrypted S3 access keys (`/api/v1/keys`), short-lived STS-style JWS exchange (`/api/v1/auth/s3-credentials` with `parent_jti` revocation cascade), SigV4 + presigned URL verification, optional direct `Bearer` PQ JWS on S3 routes, and glob OR-merged bucket/prefix RBAC.
- **Storage Backends**:
  - `ecstore`: Multi-drive Reed-Solomon erasure coding (`rustfs-erasure-codec`) with per-shard SHA-256 bitrot detection, transparent reconstruction on read, `silo admin heal`, and `silo admin topology`.
  - `fs`: Single-directory S3 backend powered by `rustfs-gateway-fs`.

## Quick Start

```sh
cp config/server.example.toml server.toml
silo admin token keygen --alg hs512 --out hs512.key
silo admin kek keygen --out s3.kek
silo serve -f server.toml
```

## Development

```sh
oslo make verify
nix flake check
```
