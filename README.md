# ocsp-nv

The Online Certificate Status Protocol, OCSP, is how a program asks the
certification authority that issued a certificate whether the certificate
has been revoked. It is specified in
[RFC 6960](https://www.rfc-editor.org/rfc/rfc6960), and the nonce that ties
an answer to its question is revised in
[RFC 8954](https://www.rfc-editor.org/rfc/rfc8954). This package writes the
request, reads the response, and checks everything a relying party must
check before it believes the answer: who signed it, whether the signature
holds, whether the signer may speak for the issuer, whether the nonce came
back, and whether the answer is current at a time the caller passes. It
reads DER with [asn1-nv](https://novo-lang.org/packages/asn1-nv) and
certificates with [x509-nv](https://novo-lang.org/packages/x509-nv). It
makes no HTTP request.

## What OCSP is

A certificate carries, in its authorityInfoAccess extension, the address of
its issuer's **responder**. A client builds an **OCSPRequest** that names the
certificates it asks about, and the responder answers with an
**OCSPResponse**.

A certificate is named by a **CertID**: a hash of the issuer's name, a hash
of the issuer's public key, and the certificate's serial number. The hash is
SHA-1 or SHA-256.

A successful response holds a **BasicOCSPResponse**: a **tbsResponseData**
with the responder's identifier, the time the response was produced and one
**SingleResponse** per certificate, and the responder's signature over it.
A SingleResponse gives the certificate's status, `good`, `revoked` (with the
time and an optional reason) or `unknown`, the time the status was known to
be correct (**thisUpdate**), and the time newer information will be
available (**nextUpdate**).

The response is signed by the issuing authority itself, or by a **delegated
responder**: a certificate the authority issued with the extended key usage
`id-kp-OCSPSigning`, which the response carries.

A **nonce** is a random value the client puts in the request. A responder
that supports it copies it into the response, which proves the response was
made for this request and is not a replay.

| Quantity | Value |
| --- | --- |
| Response status: successful | 0 |
| Response status: malformedRequest, internalError, tryLater | 1, 2, 3 |
| Response status: sigRequired, unauthorized | 5, 6 |
| Response type this package reads | `1.3.6.1.5.5.7.48.1.1` (id-pkix-ocsp-basic) |
| Nonce extension | `1.3.6.1.5.5.7.48.1.2` |
| Nonce length | 1 to 32 bytes |
| SHA-1 identifier | `1.3.14.3.2.26` |
| SHA-256 identifier | `2.16.840.1.101.3.4.2.1` |
| Responder signing purpose | `1.3.6.1.5.5.7.3.9` |
| Default clock skew accepted | 300 seconds |

## Install

```
novo pkg add ocsp-nv
```

## Example

The program below asks about one certificate, reads the answer and checks
it. The bytes of the certificate, its issuer and the answer are the
caller's: this package does not fetch them. The request goes to the
responder named in the certificate as an HTTP POST with the content type
`application/ocsp-request`, and the body of the reply is the answer.

```novo
use std.bytes
use asn1read
use civil
use x509cert
use ocsperr
use ocspreq
use ocspresp
use ocspcheck
use ocspsig

fn main() [io]
    // The certificate, its issuer, and the responder's answer, as the
    // host read them.
    let leaf_der = bytes.zeros(0)
    let issuer_der = bytes.zeros(0)
    let answer = bytes.zeros(0)
    // The nonce comes from the caller's random source, and the moment
    // from its clock.
    let nonce = bytes.from_hex("0123456789abcdef0123456789abcdef") ?? bytes.zeros(0)
    let now = civil.datetime(civil.date_from_epoch_day(20763), civil.midnight())

    match x509cert.parse(leaf_der, asn1read.default_limits())
        Err(e)   => println(e.message())
        Ok(leaf) =>
            match x509cert.parse(issuer_der, asn1read.default_limits())
                Err(e)     => println(e.message())
                Ok(issuer) =>
                    let id = ocspreq.cert_id_for(OcspSha1, leaf_der, leaf, issuer)
                    // POST this to the responder:
                    match ocspreq.encode_request([id], Some(nonce))
                        Err(e)  => println(e.message())
                        Ok(req) => println("request of ${bytes.len(req)} bytes")
                    // And check what comes back:
                    match ocspresp.parse_response(answer, asn1read.default_limits())
                        Err(e)   => println(e.message())
                        Ok(resp) =>
                            match ocspcheck.check(ocspsig.verifier(), issuer_der, issuer, answer, resp, id,
                                                  Some(nonce), now, ocspcheck.default_policy())
                                Err(e) => println(e.message())
                                Ok(s)  => println(ocspresp.cert_status_name(s.status))
```

Build and test with `novo pkg build` and `novo test`.

## What the package contains

| Module | Contents |
| --- | --- |
| `ocsperr` | The refusals, the response statuses and the freshness verdicts, each with its words. |
| `ocspoid` | The object identifiers OCSP names: the two hashes, the response type, the nonce. |
| `ocspext` | The helpers the other modules share: the extensions of a request or a response and the nonce. |
| `ocspreq` | The CertID, the request with its nonce, and reading a request. |
| `ocspresp` | The response: status, BasicOCSPResponse, SingleResponses, responder identifier, and the lookup of the answer for a CertID. |
| `ocspcheck` | The checks of RFC 6960 section 3.2: the responder's authority, the signature, the nonce and the freshness rule, and `check`, which runs them in order. |
| `ocspsig` | An x509-nv signature verifier for ECDSA on P-256 with p256-nv and for RSA PKCS #1 v1.5 with rsa-nv. |

## How to choose an entry point

**`ocspcheck.check` is the whole job in one call.** The verifier, the
issuer, the response, the CertID asked about, the nonce sent, the time and
the policy go in. The answer about the certificate, or the first check that
failed, comes out. A program deciding whether to trust a certificate calls
this.

**The functions of `ocspresp` are for a program that wants to know what a
response says.** A monitor that records `thisUpdate` and `nextUpdate`, or a
tool that prints what a responder returns, needs no verifier.

**`ocspreq` alone is for a program that only asks.** A script that builds a
request and sends it with another tool uses `cert_id_for` and
`encode_request`.

**The separate checks of `ocspcheck` are for a program that applies its own
policy.** `responder_key`, `verify_signature`, `nonce_check` and `freshness`
each answer one question, so a caller can see which it skipped.

## The rules a user needs

1. **A CertID hashes two things, and neither is the whole certificate.** The
   name hash is over the DER bytes of the issuer's name as the certificate
   being checked carries them (RFC 6960 section 4.1.1). The key hash is over
   the bytes inside the BIT STRING of the issuer's SubjectPublicKeyInfo.
   `cert_id_for` does both, from the buffer the certificate was parsed from.
2. **Ask with SHA-1 unless the responder is known to accept more.** RFC 6960
   section 4.3 requires a responder to accept SHA-1. Some refuse anything
   else, and the DigiCert responder answered a SHA-256 request with status
   `unauthorized`.
3. **`good` means "not revoked", not "issued".** RFC 6960 section 2.2 says a
   `good` answer does not say the certificate was ever issued or that its
   validity period has begun. A caller that needs either checks the
   certificate.
4. **`unknown` is not `good`.** The responder does not know the certificate
   and says nothing about it.
5. **A response that is not successful carries no answer.** `tryLater` asks
   the client to retry, and `unauthorized` and `sigRequired` are refusals. None
   of them is evidence about the certificate.
6. **The signer must be the issuer or a delegate of the issuer.** A response
   signed by the issuer's key needs nothing more. A response signed by
   another key needs that key's certificate in the response, signed by the
   issuer, valid at the time given, and carrying the OCSP signing purpose
   (RFC 6960 section 4.2.2.2). `responder_key` applies this rule.
7. **A signature is checked by a verifier you supply, and "cannot check" is
   not "good".** x509-nv takes the check as a value. `ocspsig.verifier`
   implements ecdsa-with-SHA256 on P-256 with p256-nv, and
   sha256WithRSAEncryption and sha384WithRSAEncryption with rsa-nv. A
   response signed with anything else is refused as
   `OcspSignatureUncheckable`, naming the algorithm.
8. **The clock is an argument.** `freshness` takes the time and answers fresh
   when `thisUpdate` is not later than the time plus the skew and `nextUpdate`
   is not earlier than the time minus the skew. With a maximum age in the
   policy, a response older than that, counted from `thisUpdate`, is too old.
9. **A response with no `nextUpdate` has no end.** RFC 6960 section 4.2.2.1
   says it means newer information is always available. It is accepted only
   when the policy sets a maximum age.
10. **A nonce asked for must come back.** `check` refuses a response whose
    nonce differs from the one sent, a response that has none when one was
    sent, and a response that has one when none was sent. A response that was
    made in advance, such as one stapled to a TLS handshake, has no nonce:
    pass `None`.
11. **Values are spans into your buffer.** The signature is computed over the
    tbsResponseData exactly as it arrived, so the response is never
    re-encoded. The buffer given to `parse_response` must outlive the values
    read from it, and is the buffer given to `check`.
12. **A response answers as many certificates as it likes.**
    `find_response` returns the answer whose hash algorithm, both hashes and
    serial number all equal the CertID asked about.

## What is not included

- **HTTP.** The caller sends the request and receives the response
  (RFC 6960 appendix A).
- **Signed requests** are NOT IMPLEMENTED. A request with an
  optionalSignature is read and reported as signed; its signature is not
  checked, and none is written.
- **Verifying other signature algorithms.** RSASSA-PSS, RSA with SHA-1 or
  SHA-512, P-384 and Ed25519 keys are reported as uncheckable. Combine
  `ocspsig.verifier` with another verifier using `x509verify.combined`.
- **Response types other than basic** are refused.
- **The `id-pkix-ocsp-nocheck` extension** of a responder's certificate is
  not interpreted, and the revocation status of a delegated responder's
  certificate is not asked.
- **The archive cutoff, CRL reference and service locator extensions** are
  carried as extensions and not interpreted.
- **Path validation of the issuer.** Whether `issuer` is itself trusted is
  x509-nv's `x509path.validate`.
- **OCSP stapling in TLS.** Extracting a response from a handshake belongs
  to the TLS package.

## Related packages

- [x509-nv](https://novo-lang.org/packages/x509-nv) reads the certificates
  and defines the verifier value that `ocspsig` implements.
- [asn1-nv](https://novo-lang.org/packages/asn1-nv) reads and writes the DER.
- [p256-nv](https://novo-lang.org/packages/p256-nv) and
  [rsa-nv](https://novo-lang.org/packages/rsa-nv) verify the signatures.
- [crypto-nv](https://novo-lang.org/packages/crypto-nv) provides SHA-1 and
  SHA-256 for the CertID.
- [calendar-nv](https://novo-lang.org/packages/calendar-nv) holds the dates.

## Tests

```bash
novo test tests/ocsp_wire_tests.nv   # requests and responses worked out by hand, faults, freshness
novo test tests/ocsp_ec_tests.nv     # an OpenSSL responder for a P-256 authority
novo test tests/ocsp_real_tests.nv   # a response from a public certification authority
bash tests/coverage.sh               # line coverage over src/, merged across the suites
```

`tests/ocsp_wire_tests.nv` holds requests and responses spelled in
hexadecimal, with the length of every structure worked out in the comment
beside it: a request with and without a nonce, a good answer with a
`nextUpdate`, a revoked answer with a reason, a nonce and a responder named
by name, an unknown answer, and each of the response statuses. It also holds
every refusal and the boundaries of the freshness rule.

`tests/ocsp_ec_tests.nv` holds requests and responses made on 2026-11-10
with OpenSSL for a certification authority with a P-256 key: good, revoked
and unknown answers, signed by the authority, by a delegated responder and
by a stranger, with and without a nonce. The requests this package writes
equal OpenSSL's byte for byte.

`tests/ocsp_real_tests.nv` holds a certificate, its issuer, a request and the
answer that `http://ocsp.digicert.com` gave for www.digicert.com on
2026-11-10 at 05:46:02Z, and its origin is in
`tests/data/digicert-2026-11-10/ORIGIN.txt`. The answer is signed with RSA
and SHA-256, and the test verifies it.

## Licence

Apache-2.0. See `LICENSE`.

<!-- docs/writing-a-readme.md is the style guide for this page. -->
