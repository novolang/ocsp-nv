# Changelog

All notable changes to ocsp-nv are recorded here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with the pre-1.0 rule that a breaking change bumps the MINOR number.

## 0.1.1

### Changed

- `ocspext.same_bytes` compares the two `Bytes` with `==` in place of comparing their hexadecimal strings.  No signature or answer of the package changed.
- The toolchain floor is 0.26.3, the release that has these calls.

## 0.1.0

First release.

### Added

- The CertID of RFC 6960 with SHA-1 and SHA-256, the request, and the
  nonce extension of RFC 8954.
- The OCSPResponse, the BasicOCSPResponse, the SingleResponses and the
  responder identifier in both forms.
- The checks of RFC 6960 section 3.2 as separate functions and as one,
  `ocspcheck.check`: the responder's authority, the signature, the nonce and
  the freshness rule with a time the caller passes.
- `ocspsig.verifier`, an x509-nv verifier for ECDSA on P-256 and for RSA
  PKCS #1 v1.5 with SHA-256 and SHA-384.
- Test vectors: requests and responses worked out by hand, responses made by
  OpenSSL for a P-256 authority, and a response fetched on 2026-11-10 from
  the responder of a public certification authority.

### Not included

- HTTP, signed requests, other signature algorithms, the nocheck extension,
  and the revocation status of a delegated responder.

This release requires novo 0.24.0 or later.
