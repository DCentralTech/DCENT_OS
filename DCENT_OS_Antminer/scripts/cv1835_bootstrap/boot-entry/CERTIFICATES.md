# Offline FIP certificate inventory

`fip_certificates.py` reports exact stored payload hashes, DER certificates,
public keys in certificates/extensions, and RSA signature matches against those
public keys. It recognizes the complete SHA-256 DigestInfo encoding and joins its
digest to exact FIP entry bytes. Unrecognized extension encodings remain opaque.

Run on a host with Python 3.11+ and `cryptography` 41+:

```sh
python3 fip_certificates.py --fip selected-fip.bin --sha256 EXACT_SHA256 \
  --require-internal-links
python3 -m unittest test_fip_certificates -v
```

The optional flag returns 2 when observed signature/digest links are absent or
mismatched; the JSON remains available for diagnosis. Input/format failures
return 2 with an error on stderr. Inputs are bounded, regular, explicitly pinned
files; no firmware instructions run and no source file is changed. RSA signature
parameters come from each certificate, including PSS parameters. Other signature
algorithms are reported as unsupported. Certificate/key/extension bounds limit
the inspection; this is an offline host tool and adds no target runtime package.

These observations do not build a trusted X.509 path, validate certificate time,
interpret unknown critical extensions as boot policy, authenticate a manufacturer,
read a device trust anchor, or establish installation acceptance. Subject/issuer
text and self-contained keys supply no external authority. The separate external
U-Boot `cvi_verify` signature image is not a FIP certificate.

API reference: [Cryptography X.509](https://cryptography.io/en/latest/x509/reference/#cryptography.x509.Certificate.signature_algorithm_parameters).
Its documented signature parameter objects are used directly by verification.

[Support open-source mining development](https://d-central.tech/fund/).
