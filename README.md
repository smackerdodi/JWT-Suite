# JWT suite — Open Suite extension

Similar to [PortSwigger's JWT Editor](https://github.com/portswigger/jwt-editor)
for Burp Suite, written against the [Open Suite] 

It adds two things to the suite:

## The "jwt suite" tab — the key ring

The JWT Editor's keys tab: generate and keep the keys you sign tokens with.

- **new symmetric key** — a random 32-byte secret (base64url)
- **new RSA key pair** — 2048-bit, PKCS#8 PEM
- **new EC key pair** — P-256, PKCS#8 PEM
- **new Ed25519 key pair** — PKCS#8 PEM
- **new key (paste material)** — an empty key; paste any material into the
  details area below the table (a secret, a `-----BEGIN PRIVATE KEY-----`
  PEM, a PKCS#1 `RSA PRIVATE KEY` PEM, a SEC1 `EC PRIVATE KEY` PEM, or a
  `PUBLIC KEY` PEM for the key-confusion attack)
- **delete** / **copy to clipboard**

## The "JSON Web Token" editor tab

Appears in any request or response editor whose message contains a JWT —
in a header value (`Authorization: Bearer ...`, a cookie, anything), in the
URL query, or in the body. It:

- decodes the token into an editable **header**, **payload** and **signature** (raw JSON exactly as the token holds it — re-signing without edits reproduces the identical token)
- lets you pick an **algorithm** (the `alg` member of the header is   rewritten when you do): `none`, `HS256/384/512`, `RS256/384/512`,   `ES256/384/512`, `PS256/384/512`, `EdDSA`
- **Sign** — signs the header.payload text with the selected key
- carries the JWT Editor's attacks:
  - **alg none** — registered `none`, signature stripped
  - **key confusion** — `RS*`/`PS*` becomes `HS*`, signed with the RSA   public key PEM (derived from a private key pair, or a pasted public key)
  - **embedded JWK** — the key's public half is written into the header's `jwk` member and the token is signed with the private half
  - **psychic signature** — CVE-2022-21449: a 64-byte all-zero signature, accepted by Java 15–18 ECDSA verification
  - **empty HMAC key** — `HS256` with a zero-length secret (the JDK refuses this, so it is computed by hand)
- **edited()** splices the re-signed token back exactly where the original lived — header value, URL query or body — and refreshes `Content-Length` when the message had one.

Signing details: PS uses RSASSA-PSS with a hash-length salt, ES uses any curve the JDK knows with the signature in the JWS `r||s` form, EdDSA is raw RFC 8032. Nothing but the JDK's own crypto is used.

## Building

Use the JDK that ships with Open Suite (the suite's classes are Java 25, so
an older system JDK cannot compile against them). From this folder:

Windows (cmd):
```
build.bat "C:\path\to\OpenSuite"
```

Linux/macOS/Git Bash:
```
./build.sh /path/to/OpenSuite
```

Both produce `jwt-suite.jar`. (Or set `OSROOT` first and run the script
without the argument.)

### Pointing the script at an AppImage

On Linux the download is one AppImage, and the folder it unpacks to is a
complete Open Suite: `app/` holds the suite's jar and `runtime/bin` holds the
JDK. Unpack it and pass that folder:

```sh
chmod +x opensuite-linux-x64.appimage
./opensuite-linux-x64.appimage --appimage-extract
ls squashfs-root/usr/lib/app/opensuite.jar squashfs-root/usr/lib/runtime/bin/javac
./build.sh squashfs-root/usr/lib
```

The folder that holds both `app/` and `runtime/` is the one the script wants;
inside the AppImage that is `squashfs-root/usr/lib`.

## Installing

Load `jwt-suite.jar` under **Extensions > Installed > Add** (the jar declares
`jwtsuite.JwtSuite` under `META-INF/services/opensuite.core.ToolModule`,
which the suite's loader picks up).

## Licence

MIT. See [LICENSE](LICENSE). The repository ships no third-party source: the
tab and the attacks are this project's own code, written against Open Suite's
extension API and the JOSE/JWT RFCs.
