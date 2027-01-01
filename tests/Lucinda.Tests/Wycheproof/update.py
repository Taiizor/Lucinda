#!/usr/bin/env python3
"""Creates the files in this directory from the test vectors of Project Wycheproof.

Wycheproof is licensed under the Apache License 2.0, see LICENSE in this directory. The files contain only the fields that WycheproofTests uses. The vectors for
ML-KEM and ML-DSA are large, so at most two for each kind of error are kept. Nothing else is changed.

Usage: update.py [--all] [module.zip]
--all keeps all vectors. Do that to test with them, but do not commit the files.
Without a path the module is downloaded from the proxy of the Go project.
"""
import gzip
import hashlib
import io
import json
import pathlib
import sys
import urllib.request
import zipfile

VERSION = "v0.0.0-20261214140904-cb2308fa39a7"
SHA256 = "4732156053d4befb3504dc540171e7006adcbe4c88650923daf84f30c756aa2c"
URL = f"https://proxy.golang.org/github.com/c2sp/wycheproof/@v/{VERSION}.zip"
ROOT = f"github.com/c2sp/wycheproof@{VERSION}"
FILES = [
    "aes_cbc_pkcs5", "aes_gcm", "ecdh_secp384r1_ecpoint", "ecdsa_secp384r1_sha384_p1363", "ed25519", "hkdf_sha256", "hkdf_sha512",
    "hmac_sha256", "hmac_sha512", "mldsa_65_verify", "mldsa_87_verify", "mlkem_768", "mlkem_768_encaps", "mlkem_1024", "mlkem_1024_encaps",
    "pbkdf2_hmacsha256", "pbkdf2_hmacsha512", "rsa_oaep_2048_sha256_mgf1sha256", "rsa_pss_2048_sha256_mgf1_32", "x25519",
]
GROUP_FIELDS = {"publicKey", "publicKeyDer", "publicKeyAsn", "privateKeyPkcs8", "tagSize", "ivSize", "encoding"}
TEST_FIELDS = {
    "tcId", "comment", "result", "flags", "key", "iv", "aad", "msg", "ct", "tag", "public", "private", "shared", "sig", "ikm", "salt", "info", "okm", "size", "seed", "c", "K",
    "ek", "ctx", "password", "iterationCount", "dkLen", "dk", "label",
}


def main():
    keep_all = "--all" in sys.argv
    paths = [argument for argument in sys.argv[1:] if argument != "--all"]
    data = pathlib.Path(paths[0]).read_bytes() if paths else urllib.request.urlopen(URL).read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("The module has another content than expected.")

    target = pathlib.Path(__file__).parent
    module = zipfile.ZipFile(io.BytesIO(data))
    (target / "LICENSE").write_bytes(module.read(f"{ROOT}/LICENSE"))
    for name in FILES:
        source = json.loads(module.read(f"{ROOT}/testvectors_v1/{name}_test.json"))
        unused = {"dk"} if name.startswith("mlkem") else {"ek"} if name in ("mlkem_768", "mlkem_1024") else set()
        kept = {}
        groups = []
        for group in source["testGroups"]:
            reduced = {key: value for key, value in group.items() if key in GROUP_FIELDS and isinstance(value, (str, int))}
            reduced["tests"] = []
            for test in group["tests"]:
                kind = (test["result"], tuple(test["flags"]))
                kept[kind] = kept.get(kind, 0) + 1
                if keep_all or not name.startswith("ml") or kept[kind] <= 2:
                    reduced["tests"].append({key: value for key, value in test.items() if key in TEST_FIELDS - unused})

            if reduced["tests"]:
                groups.append(reduced)

        text = json.dumps(groups, separators=(",", ":")).encode()
        (target / f"{name}.json.gz").write_bytes(gzip.compress(text, 9, mtime=0))
        print(f"{name}: {sum(len(group['tests']) for group in groups)} tests, {(target / f'{name}.json.gz').stat().st_size // 1024} KB")


main()
