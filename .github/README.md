<p align="center">
  <img src="https://raw.githubusercontent.com/pasadizo-net/.github/main/assets/banner.png" alt="Pasadizo, a secret passage for your whole network" width="100%">
</p>

<p align="center">
  <a href="https://github.com/pasadizo-net/utls/actions/workflows/pasadizo-ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/pasadizo-net/utls/pasadizo-ci.yml?branch=main&label=ci"></a>
  <a href="../LICENSE"><img alt="License: BSD-3-Clause" src="https://img.shields.io/badge/license-BSD--3--Clause-1E1B4B"></a>
  <a href="https://github.com/metacubex/utls"><img alt="Based on metacubex/utls" src="https://img.shields.io/badge/based%20on-metacubex%2Futls-64748B"></a>
</p>

# utls for Pasadizo

This repository is [metacubex/utls](https://github.com/metacubex/utls), the fork of [uTLS](https://github.com/refraction-networking/utls) that sing-box uses, with the changes that [Pasadizo](https://github.com/pasadizo-net/pasadizo) needs in it. It is upstream's history up to `v1.9.0-alpha.1` (commit `89a07ad380e2`, the version sing-box pins), and each change is one commit on top of it. The changes are not offered upstream.

**This repository is not affiliated with uTLS, metacubex/utls, sing-box or their authors**, and it is not endorsed by them. Report problems with this build here, never upstream.

Pasadizo takes it with a `replace` of `github.com/metacubex/utls` in its `go.mod`, so the module path stays upstream's and no import changes. It needs Go 1.27 or later, for `crypto/mldsa`.

## The changes

| Change | Files |
| --- | --- |
| The client verifies an ML-DSA server certificate (ML-DSA-44, -65 and -87, `0x0904`–`0x0906`, draft-ietf-tls-mldsa) and its CertificateVerify in TLS 1.3, ported from Go 1.27's `crypto/tls`. Upstream refuses such a certificate with "unsupported type of public key" before any hook runs. ML-DSA is accepted only when the ClientHello offered it, as a spec does (Chrome sends it since Chrome 158). The default lists of the library do not offer it, so a client or server that does not ask for ML-DSA is unchanged. | `auth.go`, `common.go`, `handshake_client.go`, `handshake_client_tls13.go`, `u_mldsa_test.go` |
