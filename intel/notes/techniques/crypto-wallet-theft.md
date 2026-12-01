---
title: Crypto wallet theft
type: technique
tags: [stealer, crypto]
severity: critical
---
# Crypto wallet theft

Stealers copy desktop wallet folders (Exodus, Electrum, Atomic) and browser-extension wallet storage, which lives in a
folder named after the extension ID (MetaMask's is `nkbihfbeogaeaoehlefnkodbefgpgknn`).

```kovert-rule
id: crypto-wallet-stealer
title: Targets cryptocurrency wallets
kind: Stealer
weight: 45
min: 3
strings:
  - "nkbihfbeogaeaoehlefnkodbefgpgknn"
  - "bfnaelmomeimhlpmgjnjophhpkkoljpa"
  - "egjidjbpglichdcondbcbdnbeeppgdph"
  - "exodus.wallet"
  - text: "\\Electrum\\wallets"
  - text: "atomic\\Local Storage"
    nocase: true
  - "wallet.dat"
```

**MITRE ATT&CK:** [[T1005]]
