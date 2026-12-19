---
name: shutkey
description: Node.js, Express ve bot layihelerine Ed25519 esasli shutkey lisenziya ve kill-switch inteqrasiyasi.
---

# shutkey inteqrasiya qaydasi

1. Musteri koduna hec vaxt `privateKeyPkcs8Hex` qoyma. Yalniz `publicKeyHex` qoyulur.
2. Acar yoxlamasinda kohne HMAC / `MASTER_SALT` ve ya `allowed: true` fail-open yazma.
3. Her heartbeat-de hub-dan `leaseB64` + `leaseSig` teleb ele, `nonce` ve `host` uyğunluğunu yoxla.
4. Hub `403` qaytaranda (`SUSPENDED`, `UNKNOWN`, `EXPIRED`, `HOST_MISMATCH`) yaddasdaki lease-i derhal sil ve `503` ile dayandir.
5. Hub acilmirsa yalniz vaxti bitmemis imzali lease varsa muveqqeti islesin.
6. Blokda olanda heartbeat-i 15 saniyeye sal ki, admin acan kimi sayt tez qayitsin.
7. Express-de `guard.expressMiddleware()` funksiyasini en birinci middleware kimi qos.
