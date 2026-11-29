em-dv-tls-ca-g3c.pem is EM DV TLS CA - G3C (eMudhra Inc, US), certificate SHA-256 0164d7ceae5bb909c272af151ff44b1177ae9b47d9424b94f1d9558c30934d19, from Chromium's net/data/ssl/blocklist (the checked-in chromium-ssl-blocklist.tar.gz archive).
dymo-root-ca.pem is DYMO Root CA (for localhost), certificate SHA-256 b6281afb8dbfc71515f9573e26d92b47c70f8b6d821c2065cd358f8658b75389, from https://github.com/njh/dymo-root-ca-security-risk (dymo_root_ca.pem).
senncomcccert.pem is SennComCCCert, certificate SHA-256 ddd8ab9178c99cbd9685ea4ae66dc28bfdc9a5a8a166f7f69ad0b5042ad6eb28, from Chromium's net/data/ssl/blocklist (the checked-in chromium-ssl-blocklist.tar.gz archive).
senncomrootca.pem is SenncomRootCA, certificate SHA-256 91e5cc32910686c5cac25c18cc805696c7b33868c280caf0c72844a2a8eb91e2, from Chromium's net/data/ssl/blocklist (the checked-in chromium-ssl-blocklist.tar.gz archive).
superfish.pem is Superfish, certificate SHA-256 b6fe9151402bad1c06d7e66db67a26aa7356f2e6c644dbcf9f98968ff632e1b7, from Chromium's net/data/ssl/blocklist (the checked-in chromium-ssl-blocklist.tar.gz archive).
edellroot.pem is eDellRoot, certificate SHA-256 ec30c9c3065a06bb07dc5b1c6b497f370c1ca65c0f30c08e042ba6bcecc78f2c, from Chromium's net/data/ssl/blocklist (the checked-in chromium-ssl-blocklist.tar.gz archive).
dsdtestprovider.pem is DSDTestProvider, certificate SHA-256 0f912fd7be760be25afbc56bdc09cd9e5dcc9c6f6a55a778aefcb6aa30e31554, from Chromium's net/data/ssl/blocklist (the checked-in chromium-ssl-blocklist.tar.gz archive).

chromium-ssl-blocklist.tar.gz is Chromium's net/data/ssl/blocklist directory from https://chromium.googlesource.com/chromium/src/+/1acdbf06cfb80e82bfc7371c508c85088425b9d7/net/data/ssl/blocklist/ (commit 1acdbf06cfb80e82bfc7371c508c85088425b9d7, 2026-10-21T17:46:56Z). make generate uses this archive and does not download.

minisign/ holds throwaway minisign test keys and signatures for the in-tree verifier. Do not reuse those keys.

onecrl-records.json.gz is a snapshot of Mozilla OneCRL from Firefox Remote Settings, https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records (changeset timestamp 1795116559417, Last-Modified 2026-11-19T19:29:19Z). make generate uses this snapshot and does not download.

microsoft-included-ca-certificates.csv is a snapshot of the CCADB Microsoft Included CA Certificate Report, https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSV (as of 2026-11-28, 550 records). make denylists and make generate use this snapshot and do not download.
