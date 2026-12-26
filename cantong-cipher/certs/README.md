# CTZIP public code-signing certificate

`CTZIP-Dev-CodeSigning.cer` is the public certificate for the **self-signed
development** Authenticode signature on the CTZIP 0.5.0-lens Windows executables.

- Subject: `CN=CTZIP Development Code Signing, O=Cantong Cipher Project, C=CN`
- SHA-1 thumbprint: `EB4D106DA58F0B4B9301B584ECF2DE68BA48F110`
- Certificate file SHA-256: `203e959a6792cccf9409c82b43223484c2963f82782ec27ad5cd12ff9c200e36`

It is **not** issued by a publicly trusted CA. The private key is not in this
repository or in the release ZIP. See [../SIGNING.md](../SIGNING.md) for
verification and the limits of this self-signed development signature.
