// Copyright 2026 Adam Shannon
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Fingerprints are derived from the Common CA Database (CCADB) Microsoft
// Included CA Certificate Report,
// https://ccadb.my.salesforce-sites.com/microsoft/IncludedCACertificateReportForMSFTCSV
// listed from https://www.ccadb.org/rootstores/usage
// See NOTICE (CDLA-2.0 Permissive).
// Only roots whose Microsoft Status is "Disabled" are included.
// "Included" roots are skipped. "NotBefore" is Microsoft date-constrained
// distrust, not a full disable, and is omitted.
// Snapshot as of 2026-11-28: 550 data rows (316 Included, 205 Disabled, 29 NotBefore, 0 other).
// 205 unique Disabled fingerprints (duplicates dropped: 0).
// Overlap with other lists (certificate SHA-256): Chromium 14, Mozilla 0,
// Apple 31, CCADB removed 43, built-in denylist 16, any of those 52.
// Fingerprints are the SHA-256 Fingerprint column, lowercase hex.
// Generated on 2026-11-29T04:10:37Z, any modifications will be overwritten
package allowlist

var microsoftDisabledBlocklistedFingerprints = []string{
	// Network Solutions; Network Solutions Certificate Authority
	`001686cd181f83a1b1217d305b365c41e3470a78a1d37b134a98cd547b92dab3`,
	// Post of Slovenia; POSTArCA
	`007e452fd5cf838946696dfe37a2db2ef3991436d27bcbab45922053c15a87a8`,
	// Agencia Notarial de Certificación (ANCERT); ANCERT Certificados Notariales
	`00ab444abd6bdba33da8de569ac4ecde326d1be1a61442d5eec3975a0c243f04`,
	// EDICOM; ACEDICOM Root
	`03950fb49a531f3e1991942398dfa9e0ea32d7ba1cdd9bc85db57ed9400b434a`,
	// U.S. Federal Public Key Infrastructure (US FPKI); Common Policy
	`04acfb3b24793f300f67ef87e44dd72cb9b28b204f389a7cd5ae28785c7d42cd`,
	// Government of Lithuania, Registru Centras; VI Registru Centras RCSC (RootCA)
	`0536801fbb443b3e905fd6d70d8c81eb88551be8061299110d2b4f82e64cade1`,
	// Certipost s.a./n.v.; Certipost E-Trust Primary Qualified CA
	`058a40323ec8c46262c3052a5d357b91ac24d3da26351b3ff4407e99f7a4e9b4`,
	// DATEV eG; CA DATEV STD 02
	`05d38c2a70bfc500ccb0cb509159b46b065c6ac9cb42d2e6f16167841434572a`,
	// IdenTrust Services, LLC; DST Root CA X3
	`0687260331a72403d909f105e69bcf0d32e1bd2493ffc6d9206d11bcd6770739`,
	// Japan Local Authority Information Systems (J-LIS); Application CA G2
	`06db3af2db7baee00c03b9578288bbde541d906eb0069327413295ffb486008e`,
	// TrustCor Systems; TrustCor RootCert CA-2
	`0753e940378c1bd5e3836e395daea5cb839e5046f1bd0eae1951cf10fec7c965`,
	// Personal I.D. LTD; PersonalID Trustworthy RootCA 2011
	`075bfcca2d55ae6e35742c32afd0ca8ea4c958feefc23224999541c033d69c8d`,
	// China Financial Certification Authority (CFCA); CFCA GT CA
	`0771920c8cb874d5c5a4dc0d6a51a2d495d38c4de2cd5b83d2a06faa051935f6`,
	// DigiCert; Equifax Secure Certificate Authority
	`08297a4047dba23680c731db6e317653ca7848e1bebd3a0b0179a707f92cf178`,
	// Skaitmeninio sertifikavimo centras (SSC); SSC Root CA B
	`0b9f26dfca684c2cfce23e4e4dd567c886ba259e1db267f9806f0c5a099711f2`,
	// DATEV eG; CA DATEV BT 03
	`0c0b6b2bd1edd7b27fead157f8e846b335b784a39f06c47216c8746f64c5ceda`,
	// AC Camerfirma, S.A.; Chambers of Commerce Root
	`0c258a12a5674aef25f28ba7dcfaeceea348e541e6f5cc4ee63b71b361606ac3`,
	// Government of Venezuela, Superintendencia de Servicios de Certificación Electrónica (SUSCERTE); Autoridad de Certificacion Raiz del Estado Venezolano
	`0e88eb6ea256e19ef8d3abd61a24d38dbad632816dd957294427e4724d81a386`,
	// DocuSign (OpenTrust/Keynectis); Class 2 Primary CA
	`0f993c8aef97baaf5687140ed59ad1821bb4afacf0aa9a58b5d57a338a3afbcb`,
	// Government of Japan, Digital Agency; ApplicationCA2 Root
	`126bf01c1094d2f0ca2e352380b3c724294546ccc65597bef7f12d8a171f1984`,
	// SI-TRUST; sigen-ca
	`12d480c1a3c664781b99d9df0e9faf3f1cacee1b3c30c3123a337a4a454ffed2`,
	// Carillon Information Security Inc.; CISRCA1
	`12ff248372bd87e44ece432198be9b04525f33dee00356fd646f8acc01412f86`,
	// DocuSign (OpenTrust/Keynectis); Certplus Root CA G1
	`152a402bfcdf2cd548054d2275b39c7fca3ec0978078b0f0ea76e561a6c7433e`,
	// DigiCert; Baltimore CyberTrust Root
	`16af57a9f676b0ab126095aa5ebadef22ab31119d644ac95cd4b93dbf3f26aeb`,
	// Pos Digicert Sdn. Bhd (Malaysia); PosDigicert Class 2 Root CA G2
	`19abcdff3a74402fa8f0ca206bf7fab0dffff3ae2bbd719584d21090a4353207`,
	// Government of South Africa, Post Office Trust Centre; SAPO Class 3 Root CA
	`1a2512cda6744abea11432a2fdc9f8c088db5a98c89e13352574cde4d9e80cdd`,
	// První certifikační autorita, a.s.; I.CA - Qualified root certificate
	`1aa980c8c0d316f25029978982f033cbb3a3f4188d669f2de6a8d84ee00a1575`,
	// DATEV eG; CA DATEV STD 01
	`1ba622b36325544ae922afc22ef9d367943794f6e16874f368a733c65c9d5279`,
	// China Internet Network Information Center (CNNIC); China Internet Network Information Center EV Certificates Root
	`1c01c6f4dbb2fefc22558b2bca32563f49844acfc32b7be4b0ff599f9e8c7af7`,
	// Government of France (ANSSI, DCSSI); IGC/A AC racine Etat francais
	`1e1a6984b4e76bd709aee3e9c9cf3118eac096dab9cc20dc25faab67297e965a`,
	// SwissSign AG; SwissSign Silver Root CA - G3
	`1e49ac5dc69e86d0565da2c1305c419330b0b781bfec50e54a1b35af7fddd501`,
	// DATEV eG; CA DATEV BT 01
	`1e910b40c08184c0ca20468e824502ff2485163f77b03bb73296823f03885621`,
	// Network Solutions; Network Solutions ECC Certificate Authority
	`2193cfea381211a1aeaa2de984e630643a87160b1208118145eafb8e1bc69958`,
	// Swisscom (Switzerland) Ltd; Swisscom Root CA 1
	`21db20123660bb2ed418205da11ee7a85a65e2bc6e55b5af7e7899c8a266d92e`,
	// Cisco; Cisco RXC-R2
	`229ccc196d32c98421cc119e78486eebef603aecd525c6b88b47abb740692b96`,
	// Izenpe S.A.; Izenpe.com
	`23804203ca45d8cde716b8c13bf3b448457fa06cc10250997fa01458317c41e5`,
	// DocuSign (OpenTrust/Keynectis); OpenTrust Root CA G2
	`27995829fe6a7515c1bfe848f9c4761db16c225929257bf40d0894f29ea8baf2`,
	// Government of Japan, Digital Agency; ApplicationCA
	`2d47437de17951215a12f3c58e51c729a58026ef1fcc0a5fb3d9dc012f600d19`,
	// Government of India, Ministry of Communications & Information Technology, Controller of Certifying Authorities (CCA); CCA India 2011
	`2d66a702ae81ba03af8cff55ab318afa919039d9f31b4d64388680f81311b65a`,
	// A-Trust; A-Trust-Root-05
	`2dde9d0c0a90e7b32b5abc01f41799d42e95a1e3c31c3b39373bb8141ea54471`,
	// Microsec Ltd.; Microsec e-Szigno Root CA
	`327a3d761abadea034eb998406275cb1a4776efdae2fdf6d0168ea1c4f5567d0`,
	// E-Tugra; EBG Elektronik Sertifika Hizmet Sağlayıcısı
	`35ae5bddd8f7ae635cffba5682a8f00b95f48462c7108ee9a0e5292b074aafb2`,
	// Agencia Notarial de Certificación (ANCERT); ANCERT Corporaciones de Derecho Publico
	`36544d2fce03c6c72b70eb1a8064264dc1511768c2d8f76a8b9f1f2bbd153b7d`,
	// DigiCert; GeoTrust Primary Certification Authority
	`37d51006c512eaab626421f1ec8c92013fc5f82ae98ee533eb4619b8deb4d06c`,
	// Deutscher Sparkassen Verlag GmbH (S-TRUST, DSV-Gruppe); S-TRUST Authentication and Encryption Root CA 2005:PN
	`37d8dc8af7867845da3344a6b1bade448d8a80e47b5579f96bf631768f9f30f6`,
	// SwissSign AG; SwissSign Platinum CA - G2
	`3b222e566711e992300dc0b15ab9473dafdef8c84d0cef7d3317b4c1821d1436`,
	// ComSign; ComSign Advanced Security CA
	`3ccc3ccfe45496d07b620dbf1328e8a1490018f48633c8a28a995ca60408b0be`,
	// SK ID Solutions AS; EE Certification Centre Root CA
	`3e84ba4342908516e77573c0992f0979ca084e4685681ff195ccba8a229b8a76`,
	// Digidentity B.V.; Digidentity L3 Root CA - G2
	`417dcf3180f4ed1a3747acf1179316cd48cb05c5788435168aed98c98cdcb615`,
	// DocuSign (OpenTrust/Keynectis); KEYNECTIS ROOT CA
	`4210f199499a9ac33c8de02ba6dbaa14408bdd8a6e324689c1922d069715a332`,
	// CertEurope France; Certeurope Root CA 2
	`42143a511a3afcdd80d555debb4191ec6bb285ee66e62ec657ed20adf7d55faa`,
	// The Uruguayan Post, “El Correo Uruguayo”; Correo Uruguayo - Root CA
	`46273285615d96e52da9fc2ed8c036f10af3d9f6280f8d288706c52b2011b4da`,
	// Government of Portugal, Sistema de Certificação Electrónica do Estado (SCEE) / Electronic Certification System of the State; ECRaizEstado
	`488e134f30c5db56b76473e608086842bf21af8ab3cd7ac67ebdf125d531834e`,
	// DigiCert; thawte Primary Root CA - G3
	`4b03f45807ad70f21bfc2cae71c9fde4604c064cf5ffb686bae5dbaad7fdd34c`,
	// WoSign CA Limited; Certification Authority of WoSign
	`4b22d5a6aec99f3cdb79aa5ec06838479cd5ecba7164f7f22dc1d65f63d85708`,
	// Government of Spain, Fábrica Nacional de Moneda y Timbre (FNMT); AC RAIZ FNMT-RCM
	`4d9ebb28825c9643ab15d54e5f9614f13cb3e95de3cf4eac971301f320f9226e`,
	// ComSign; ComSign Secured CA
	`507941c74460a0b47086220d4e9932572ab5d1b5bbcb8980ab1cb17651a844d2`,
	// DigiCert; Symantec Class 3 Public Primary Certification Authority - G4
	`53dfdfa4e297fcfe07594e8c62d5b8ab06b32c7549f38a163094fd6429d5da43`,
	// LuxTrust; LuxTrust Global Root 2
	`54455f7129c20b1447c418f997168f24c58fc5023bf5da5be2eb6e1dd8902ed5`,
	// DATEV eG; CA DATEV STD 03
	`54ae8a683fe2d78ff1ef0e0b3f58425092953ba08c67fe4a95595d1cebcdcb30`,
	// Japan Local Authority Information Systems (J-LIS); Application CA G3 Root
	`54b4fc43d44aa4ca9fc03ca7e9949fbae267a064d02da21852412a381b5d1537`,
	// Government of Uruguay, Agency for E-Government and Information Society (AGESIC); Autoridad Certificadora Raíz Nacional de Uruguay
	`5533a0401f612c688ebce5bf53f2ec14a734eb178bfae00e50e85dae6723078a`,
	// Consejo General de la Abogacía Española; Autoridad de Certificacion de la Abogacia
	`5607e260163f49c8ea4175a1c0a53b13195cb7d07845611e943a2ff507036834`,
	// SwissSign AG; SwissSign Platinum Root CA - G3
	`59b3829f1ff443344958fae8bff621b684c848cfbf7ead6b63a6ca50f2794f89`,
	// HALCOM d.d.; Halcom CA FO
	`5a1b5d6bc65523b40a6deffa45b48e4288ae8dd86dd70a5b858d4a5affc94f71`,
	// TrustCor Systems; TrustCor ECA-1
	`5a885db19c01d912c5759388938cafbbdf031ab2d48e91ee15589b42971d039c`,
	// SSL.com; SSL.com EV Root Certification Authority RSA
	`5adfa25013bed3710831572de51c4b9a21171c00313249c4cb4719d37fbb8d20`,
	// Government of Spain, Ministerio de Trabajo e Inmigración (MTIN); AC1 RAIZ MTIN
	`5b1d9d24de0afea8b35ba04a1c3e25d0812cdf7c4625de0a89af9fe4bbd1bb15`,
	// DigiCert; VeriSign Time Stamping CA
	`5b789987f3c4055b8700941b33783a5f16e0cff937ea32011fe04779f7635308`,
	// DigiCert; GeoTrust Primary Certification Authority - G2
	`5edb7ac43b82a06a8761e8d7be4979ebf2611f7dd79bf91c1c6b566a219ed766`,
	// DigiCert; Equifax Secure Global eBusiness CA-1
	`5f0b62eab5e353ea6521651658fbb65359f443280a4afbd104d77d10f9f04c07`,
	// Government of India, Ministry of Communications & Information Technology, Controller of Certifying Authorities (CCA); CCA India 2014
	`60109bc6c38328598a112c7a25e38b0f23e5a7511cb815fb64e0c4ff05db7df7`,
	// TrustFactory(Pty)Ltd; TrustFactory SSL Root Certificate Authority
	`608142da5c675dd47c1aa3a26ee329e24e81d5ff3b94017bc1c1a0c37db4c1a0`,
	// Taiwan-CA Inc. (TWCA); TWCA Root Certification Authority
	`632d80bb096d209677d1734e5b35ea9d3019b9c44f8fcb2640c879039ac94ee8`,
	// První certifikační autorita, a.s.; I.CA - Standard Certification Authority, 09/2009
	`6468bf8cf3cf688ebb2a6841bd70e97b5229b49df8690d7b74193e9ce3886141`,
	// Government of The Netherlands, PKIoverheid (Logius); Staat der Nederlanden Root CA - G2
	`668c83947da63b724bece1743c31a0e6aed0db8ec5b31be377bb784f91b6716f`,
	// Sectigo; AddTrust External CA Root
	`687fa451382278fff0c8b11f8d43d576671c6eb2bceab413fb83d965d06d2ff2`,
	// DigiCert; VeriSign Class 3 Public Primary Certification Authority - G4
	`69ddd7ea90bb57c93e135dc85ea6fcd5480b603239bdc454fc758b2a26cf7f79`,
	// DigiCert; Thawte Timestamping CA
	`6b6c1e01f590f5afc5fcf85cd0b9396884048659fc2c6d1170d68b045216c3fd`,
	// A-Trust; A-Trust-Qual-03
	`6baf50ae3467eff3c35fefdc76a02a97fab6267723eda91e99f1b3dc2b28f82e`,
	// DocuSign (OpenTrust/Keynectis); Certplus Root CA G2
	`6cc05041e6445e74696c4cfbc9f80f543b7eabbb44b4ce6f787c6a9971c42f17`,
	// Department of Defence Australia; ADOCA02
	`6ccfd302fc44bf4599329b9750878ea44e7e8566564bcbd586169762dd10c74e`,
	// Macao Post and Telecommunications Bureau; Macao Post eSignTrust Root Certification Authority (G02)
	`6ea1db6719d6041a06fc0898e5b3cf349a8fa8ecee85edb005965628f617f7c8`,
	// Government of South Africa, Post Office Trust Centre; SAPO Class 4 Root CA
	`6ed99f7d1b562e464a032c861dbb4137805377fa7f5683f0d4da992b41306a6c`,
	// Korea Information Security Agency (KISA); KISA RootCA 1
	`6fdb3f76c8b801a75338d8a50a7c02879f6198b57e594d318d3832900fedcd79`,
	// Sectigo; UTN-USERFirst-Object
	`6fff78e400a70c11011cd85977c459fb5af96a3df0540820d0f4b8607875e58f`,
	// Government of Taiwan, Government Root Certification Authority (GRCA); Government Root Certification Authority
	`70b922bfda0e3f4a342e4ee22d579ae598d071cc5ec9c30f123680340388aea5`,
	// Orange Polska S.A.; Signet Root CA
	`7286ce249fe9e32bd4752257c17cd8f6991a9c1e6f1a3cc73304ed023e6ae4eb`,
	// Government of Spain, Dirección General de la Policía – Ministerio del Interior – España.; AC RAIZ DNIE
	`739710c5245e33ec8a243a1b20048fc9d5f4528599213845c164d004b8b667f9`,
	// SI-TRUST; sigov-ca
	`74cb3a4ea791afb0a2d1a0b13301b3bee0e50ad5c79a1a6f2c663e6f4ee7a484`,
	// Government of Taiwan, Government Root Certification Authority (GRCA); Government Root Certification Authority
	`7600295eefe85b9e1fd624db76062aaaae59818a54d2774cd4c0b2c01131e1b3`,
	// Government of Lithuania, Registru Centras; RCSC RootCA
	`7707bb2be9f7ce057060b8308c3bc087b56529b3638eaf5b2a8049c8e15ed720`,
	// AOL; America Online Root Certification Authority 1
	`77407312c63a153d5bc00b4e51759cdfdac237dc2a33b67946e98e9bfa680ae3`,
	// První certifikační autorita, a.s.; I.CA - Standard root certificate
	`77a03f69e4f3955589acaca06f6773a0d98d16dea05c6d94ee3ef6fb2beb7605`,
	// Government of Mexico, Autoridad Certificadora Raiz de la Secretaria de Economia; Autoridad Certificadora Raiz de la Secretaria de Economia
	`77e04c9a751c73f23e2a1336112ec8d5153d382a152fed89d7532c3102771f3c`,
	// Telia Company; Sonera Class2 CA
	`7908b40314c138100b518d0735807ffbfcf8518a0095337105ba386b153dd927`,
	// SwissSign AG; SwissSign Gold Root CA - G3
	`7af6ea9f753a1e709bd64d0beb867c11e8c295a56e24a6e0471459dccdaa1558`,
	// Collegio de Registradores Mercantile (Spanish Property & Commerce Registry); Registradores de España - CA Raíz
	`7d2bf3489ebc9ad3448b8b0827715a3cbfe3d523e3b56a9b5fc1d2a2da2f20fe`,
	// WoSign CA Limited; Class 1 Primary CA
	`7d8ce822222b90c0b14342c7a8145d1f24351f4d1a1fe0edfd312ee73fb00149`,
	// NETLOCK; NetLock Kozjegyzoi (Class A) Tanusitvanykiado
	`7f12cd5f7e5e290ec7d85179d5b72c20a5be7508ffdb5bf81ab9684a7fc9f667`,
	// Agencia Notarial de Certificación (ANCERT); ANCERT Certificados CGN
	`8177d1a82ba501afdd1e9483ad7da912ee1e9fcb2a5a061fa3c479fa804ce6ba`,
	// DATEV eG; CA DATEV BT 02
	`81c2568503eb3be5eec366653960e6d1be9448915e4605b793fbeb34ccb2470f`,
	// Cisco; Cisco Root CA 2048
	`8327bc8c9d69947b3de3c27511537267f59c21b9fa7b613fafbccd53b7024000`,
	// DigiCert; VeriSign Class 3 Public PCA – G2
	`83ce3c1229688a593d485f81973c0f9195431eda37cc5e36430e79c7a888638b`,
	// A-Trust; A-Trust-nQual-03
	`8688e58f4c7a945fadce7f62bfef521b82da7dc38bfdb0163478a5fe42e57870`,
	// Microsoft Corporation; Microsoft Root Certificate Authority
	`885de64c340e3ea70658f01e1145f957fcda27aabeea1ab9faa9fdb0102d4077`,
	// NLB Nova Ljubljanska Banka d.d. Ljubljana; ACNLB
	`894ce6ddb012cb3f736954668de63f436080e95f17b7a81bd924eb21bee9e440`,
	// DigiCert; Symantec Enterprise Mobile Root for Microsoft
	`8a5e4881d42f7475e8ec3726fcd5e51884aa04daa9fa7adac8cd26452cf885d4`,
	// HALCOM d.d.; Halcom Root CA
	`8b3fdb151af759c566143e07c950ede4f9e8c7cf808453d33bcb78e52a400af9`,
	// WoSign CA Limited; CA WoSign ECC Root
	`8b45da1c06f791eb0cabf26be588f5fb23165c2e614bf885562d0dce50b29b02`,
	// DATEV eG; CA DATEV INT 03
	`8ba1bd9c88efb3947e60ebe21137f81df7f09994cef27f097055018b8194c634`,
	// Government of Spain, Autoritat de Certificació de la Comunitat Valenciana (ACCV); Root CA Generalitat Valenciana
	`8c4edfd04348f322969e7e29a4cd4dca004655061c16e1b076422ef342ad630e`,
	// Deutscher Sparkassen Verlag GmbH (S-TRUST, DSV-Gruppe); TC TrustCenter Class 3 CA II
	`8da084fcf99ce07722f89b3205939806fa5cb811e1c813f6a108c7d336b3408e`,
	// D-Trust; D-TRUST Root Class 2 CA 2007
	`8da75f1327217c88060fd2529eff2816e50b0c74541ea4ea3dfcee66a71efe09`,
	// D-Trust; D-TRUST Root Class 3 CA 2007
	`90f3e05396995ff20922c44592db62d7845e1bf64aef512cca75bc669caa2479`,
	// Disig, a.s.; CA Disig
	`92bf5119abeccad0b1332dc4e1d05fba75b5679044ee0ca26e931f744f2f33cf`,
	// Nets DanID; TRUST2408 OCES Primary CA
	`92d8092ee77bc9208f0897dc05271894e63ef27933ae537fb983eef0eae3eec8`,
	// Shanghai Electronic Certification Authority Co., Ltd.; UCA Root
	`93e65ec762f055dc718a332582c41a04430d72e3cb87e8b897b67516f0d1aa39`,
	// Swiss BIT, Swiss Federal Office of Information Technology, Systems and Telecommunication (FOITT); Swiss Government Root CA III
	`958abbaeff760f4fbf66ff0f2c2708f4739b2c686127239a2c4ec87a68a984c8`,
	// DigiCert; Cybertrust Global Root
	`960adf0063e96356750c2965dd0a0867da0b9cbd6e77714aeafb2349ab393da3`,
	// DATEV eG; CA DATEV INT 02
	`997e15c5a4481a8598499753971ee2601d1047c3635aff21af4221a817fd2d96`,
	// Government of Sweden (Försäkringskassan); Swedish Government Root Authority v2
	`9cefb0cb7b74e642932532831e0dc8f4d68ad414261fc3f474b795e72a164e57`,
	// DigiCert; GeoTrust Universal CA 2
	`a0234f3bc8527ca5628eec81ad5d69895da5680dc91d1cb8477f33f878b95b0b`,
	// DigiCert; GeoTrust Universal CA
	`a0459b9f63b22559f5fa5d4c6db3f9f72ff19342033578f073bf1d1b46cbb912`,
	// LuxTrust; LuxTrust Global Root
	`a1b2dbeb64e706c6169e3c4118b23baa09018a8427666d8bf0e28891ec051950`,
	// Shanghai Electronic Certification Authority Co., Ltd.; UCA Global Root
	`a1f05ccb80c2d710ec7d479abdcbb879e58d7edb7149fe78a87884e3d0bad0f9`,
	// SECOM Trust Systems Co., Ltd.; Security Communication EV RootCA1
	`a22dba681e97376e2d397d728aae3a9b6296b9fdba60bc2e11f647f2c675fb37`,
	// Swiss BIT, Swiss Federal Office of Information Technology, Systems and Telecommunication (FOITT); Admin-Root-CA
	`a31f093053bd12c1f5c3c6efd498023fd2914d7758d05d698ce084b50626e0e5`,
	// Swiss BIT, Swiss Federal Office of Information Technology, Systems and Telecommunication (FOITT); Swiss Government Root CA II
	`a3d7435a18c46b23b6a4f8929cd59050c9168b03a7fad532626f297cac5356e4`,
	// DigiCert; thawte Primary Root CA - G2
	`a4310d50af18a6447190372a86afaf8b951ffb431d837f1e5688b45971ed1557`,
	// DigiCert; QuoVadis Root Certification Authority
	`a45ede3bbbf09c8ae15c72efc07268d693a21c996fd51e67ca079460fd6d8873`,
	// DigiCert; GTE CyberTrust Global Root
	`a53125188d2110aa964b02c7b7c6da3203170894e5fb71fffb6667d5e6810a36`,
	// Certicámara; AC Raíz Certicámara S.A.
	`a6c51e0da5ca0a9309d2e4c0e40c2af9107aae8203857fe198e3e769e343085c`,
	// Athens Exchange S.A. (Athex); ATHEX Root CA
	`a73563e859cbcfa173cf3285debf2578ede15d47a3bee385861ab7a4fb6d7b6e`,
	// Telekom Applied Business Malaysia (TMCA); TM Applied Business Root Certificate
	`a9c77af1bcdfaa3739442b0b2734c68eaf2e9833f0d766fbcaa6f2aeb42dec02`,
	// Government of Latvia, Latvian State Radio & Television Centre (LVRTC); VAS Latvijas Pasts SSI(RCA)
	`aad9ceed5aa6b1cea28596a8e4e1abed9386d6ebc9d4aad9acde0fa36ba069d0`,
	// DigiCert; Thawte Premium Server CA
	`ab7036365c7154aa29c2c29f5d4191163b162a2225011357d56d07ffa7bc1f72`,
	// DigiCert; VeriSign4
	`ac1fae74b4e97106092131f2e7f746b6734386742bdfd8423731aed14a4ce446`,
	// PostSignum; PostSignum Root QCA 2
	`ad016f958050e0e7e46fae7dcc50197ed8e3ff0a4b262e5ddcdb3edddc7d6578`,
	// ComSign; ComSign CA
	`ae4457b40d9eda96677b0d3c92d57b5177abd7ac1037958356d1e094518be5f2`,
	// Actalis; Actalis Authentication CA G1
	`afe80a97ea11159190e927e08ec2e60c59a40559483a3fee838a85321b3aeaad`,
	// Skaitmeninio sertifikavimo centras (SSC); SSC GDL CA Root A
	`b0428b08c228c43f6f9aa0fc29e9d602ed1098ff6f153c6733383fea17216528`,
	// Izenpe S.A.; Izenpe.com
	`b0877aee2d39274df831f66fdeeb7717557c258fc9eb55231a9f8a647a75433f`,
	// E-Tugra; E-Tugra Certification Authority
	`b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c`,
	// Inera AB (SITHS); SITHS CA v3
	`b2f3c4216af7aff72462466dc13cd2810db8eed853eabb9a063a608efc18fbe8`,
	// DigiCert; Symantec Class 3 Public Primary Certification Authority - G6
	`b32396746453442f353e616292bb20bbaa5d23b546450fdb9c54b8386167d529`,
	// DigiCert; Thawte Server CA
	`b4410b73e2e6eaca47fbc42f8fa4018af4381dc54cfaa84450461eed09454de9`,
	// DigiCert; GeoTrust Primary Certification Authority - G3
	`b478b812250df878635c2aa7ec7d155eaa625ee82916e2cd294361886cd1fbd4`,
	// GoDaddy; Starfield Services Root Certificate Authority
	`b5bd2cb79cbd1907298d6bdf4842e516d8c78fa6fc96d25f71af814e16cc245e`,
	// Autoridad de Certificación (ANF AC); ANF Server CA
	`b644d955fff29b74e3b5687e908ee7c3c9197ba3336cc6328531f6c057d677fd`,
	// DocuSign (OpenTrust/Keynectis); OpenTrust Root CA G3
	`b7c36231706e81078c367cb896198f1e3208dd926949dd8f5709a410f75b6292`,
	// Government of France (ANSSI, DCSSI); IGC/A
	`b9bea7860a962ea3611dab97ab6da3e21c1068b97d55575ed0e11279c11c8932`,
	// První certifikační autorita, a.s.; I.CA - Qualified Certification Authority, 09/2009
	`c0c05a8d8da55eaf27aa9b910b0a6ef0d8bbded346928db872e182c2073e9802`,
	// Athens Exchange S.A. (Athex); ATHEX Root CA G2
	`c1727f3b673e6ae7f12f23d789a7be38b918223ef6911c592da1f583444a547e`,
	// DocuSign (OpenTrust/Keynectis); Class 3 Primary CA
	`c1b12f480020336e5b04f520bc19c2e2e10ab42c9d9235f05cbec33ffa4d4dea`,
	// Skaitmeninio sertifikavimo centras (SSC); SSC GDL CA Root B
	`c31eef5682abb551ebc828ded84098518a6768526d152ee164cfb972a1425d53`,
	// Government of India, Ministry of Communications & Information Technology, Controller of Certifying Authorities (CCA); CCA India 2015 SPL
	`c34c5df53080078ffe45b21a7f600469917204f4f0293f1d7209393e5265c04f`,
	// Start Commercial (StartCom) Ltd.; StartCom Certification Authority
	`c766a9bef2d4071c863a31aa4920e813b2d198608cb7b7cfe21143b836df09ea`,
	// Agence Nationale de Certification Electronique; Tunisian Root Certificate Authority - TunRootCA2
	`c795ff8ff20c966688f064a1e091421d3110a3456c17ec2404b998738741f622`,
	// Start Commercial (StartCom) Ltd.; StartCom Certification Authority G2
	`c7ba6567de93a798ae1faa791e712d378fae1f93c4397fea441bb7cbe6fd5995`,
	// DigiCert; GeoTrust Global CA 2
	`ca2d82a08677072f8ab6764ff035676cfe3e5e325e012172df3f92096db79b85`,
	// Google Trust Services LLC; GlobalSign
	`ca42dd41745fd0b81eb902362cf9d8bf719da1bd1b1efc946f5b4c99f42c1b9e`,
	// Government of Venezuela, Superintendencia de Servicios de Certificación Electrónica (SUSCERTE); Autoridad de Certificacion Raiz del Estado Venezolano
	`ca7a5e68c53d2c51f72f6b465d3ed753f5903ec7901c8d0f55d868337c81975a`,
	// Government of Brazil, Instituto Nacional de Tecnologia da Informação (ITI); Autoridade Certificadora Raiz Brasileira v1
	`cbd8ed38d4a2d677d453d70dd8890af4f6374cba6299943f1ab3a6936c6fd795`,
	// DocuSign (OpenTrust/Keynectis); Class 3P Primary CA
	`ccc89489371bad111c90619bea240a2e6dadd99f9f6e1d4d41e58ed6de3d0285`,
	// Government of Latvia, Latvian State Radio & Television Centre (LVRTC); E-ME SSI (RCA)
	`cd0b3b2aa174b55f18c7502f3c3a76f2198175ce45637370cf4f48b9c2ce4fbf`,
	// Post of Serbia; Posta CA Root
	`cd201256fe5ced0bfff8df595fff36b1416d5313a999f532ef4a9915df96dee0`,
	// DocuSign (OpenTrust/Keynectis); Class 3TS Primary CA
	`ce7dd096c8fde2bf5c438edb574bd6454385334ee8ff106c0f93d5051be6bac3`,
	// Japan Local Authority Information Systems (J-LIS); Application CA G4 Root
	`d1a0319098034e3aec729a0b5c3111229d9d26e3e623e8c5e6843fa06ee8e2e4`,
	// TrustCor Systems; TrustCor RootCert CA-1
	`d40e9c86cd8fe468c1776959f49ea774fa548684b6c406f3909261f4dce2575c`,
	// Government of The Netherlands, PKIoverheid (Logius); Staat der Nederlanden Root CA
	`d41d829e8c1659822af93fce62bffcde264fc84e8b950c5ff275d052354695a3`,
	// WoSign CA Limited; Certification Authority of WoSign G2
	`d487a56f83b07482e85e963394c1ecc2c9e51d0903ee946b02c301581ed99e16`,
	// WoSign CA Limited; CA 沃通根证书
	`d6f034bd94aa233f0297eca4245b283973e447aa590f310c77f48fdf83112254`,
	// Deutscher Sparkassen Verlag GmbH (S-TRUST, DSV-Gruppe); S-TRUST Universal Root CA
	`d80fef910ae3f104723b045cec2d019f441ce6213adf156791e70c1790110a31`,
	// Swisscom (Switzerland) Ltd; Swisscom Root EV CA 2
	`d95fea3ca4eedce74cd76e75fc6d1ff62c441f0fa8bc77f034b19e5db258015d`,
	// Network Solutions; Network Solutions RSA Certificate Authority
	`ddbf149733bc2bf8a09d7f012b01a6dea11d7bae26713783ef6407a2495bf189`,
	// Certipost s.a./n.v.; Certipost E-Trust TOP Root CA
	`ddff53ecd7743b60bb7b2795ff5732fa785f9a14df1120fb40a38cf84ca2a566`,
	// Digidentity B.V.; Digidentity Services Root CA
	`e28097721a8cab8880af80fdef8902b1f15bc7473ad68ec22991257a910d9ea2`,
	// China Internet Network Information Center (CNNIC); CNNIC ROOT
	`e28393773da845a679f2080cc7fb44a3b7a1c3792cb7eb7729fdcb6a8d99aea7`,
	// Government of Turkey, Kamu Sertifikasyon Merkezi (Kamu SM); TÜBİTAK UEKAE Kök Sertifika Hizmet Sağlayıcısı - Sürüm 3
	`e4c73430d7a5b50925df43370a0d216e9a79b9d6db8373a0c69eb1cc31c7c52a`,
	// NETLOCK; NetLock Minositett Kozjegyzoi (Class QA) Tanusitvanykiado
	`e606ddeee2ee7f5cdef5d9058ff8b7d0a9f042877f6a171ed8ff6960e4cc5ea5`,
	// e-Guven Elektronik Bilgi Guvenligi A.S.; e-Guven Kok Elektronik Sertifika Hizmet Saglayicisi
	`e609078465a419780cb6ac4c1c0bfb4653d9d9cc6eb3946eb7f3d69997bad598`,
	// Skaitmeninio sertifikavimo centras (SSC); SSC Root CA C
	`e6e4a951ecbf7d8edc01bc873f7b6fd35868bdb10ed786f3a1b1ee16d8cec3e9`,
	// SECOM Trust Systems Co., Ltd.; Security Communication RootCA1
	`e75e72ed9f560eec6eb4800073a43fc3ad19195a392282017895974a99026b6c`,
	// DigiCert; VeriSign Class 3 Public PCA - MD2
	`e7685634efacf69ace939a6b255b7b4fabef42935b50a265acb5cb6027e44e70`,
	// Swiss BIT, Swiss Federal Office of Information Technology, Systems and Telecommunication (FOITT); AdminCA-CD-T01
	`eac0220c5c9fecc5121d3720872d06707b5266be25d4ebb56ab804bbbf85fe03`,
	// DigiCert; VeriSign Class 3 Public Primary Certification Authority - G3
	`eb04cf5eb1f39afa762f2bb120f296cba520c1b97db1589565b81cb9a17b7244`,
	// SK ID Solutions AS; Juur-SK
	`ecc3e9c3407503bee091aa952f41348ff88baa863b2264befac807901574e939`,
	// AC Camerfirma, S.A.; Global Chambersign Root
	`ef3cb417fc8ebf6f97876c9e4ece39de1ea5fe649141d1028b7d11c0b2298ced`,
	// DATEV eG; CA DATEV INT 01
	`efb5157e9c66caa1dcc63c9fac0127cde83b7a426c4579b7b43a41ba46a56deb`,
	// Certipost s.a./n.v.; Certipost E-Trust Primary Normalised CA
	`f00355eef101c7df4e46cce6417dffce3db82dbb1369c3b439c4e33bee445c42`,
	// Government of Finland, Population Register Centre’s (Väestörekisterikeskus, VRK); VRK Gov. Root CA
	`f008733ec500dc498763cc9264c6fcea40ec22000e927d053ce9c90bfa046cb2`,
	// Swisscom (Switzerland) Ltd; Swisscom Root CA 2
	`f09b122c7114f4a09bd4ea4f4a99d558b46e4c25cd81140d29c05613914c3841`,
	// Skaitmeninio sertifikavimo centras (SSC); SSC Root CA A
	`f1b13f5c9a326403b0f31bbe7699cd17c7d1c0b981586dd1a7b219c52508fe99`,
	// A-Trust; A-Trust-Qual-02
	`f28630babf256e567b5821069fcf13148ab9a23e28fc0d70615aae6ed284f4c8`,
	// Microsoft Corporation; Microsoft Root Authority
	`f38406e540d7a9d90cb4a9479299640ffb6df9e224ecc7a01c0d9558d8dad77d`,
	// Disig, a.s.; CA Disig Root R1
	`f96f23f4c3e79c077a46988d5af5900676a0f039cb645dd17549b216c82440ce`,
	// Government of Hong Kong (SAR), Hongkong Post, Certizen; Hongkong Post Root CA 1
	`f9e67d336c51002ac054c632022d66dda2e7e3fff10ad061ed31d8bbb410cfb2`,
	// Krajowa Izba Rozliczeniowa S.A. (KIR); SZAFIR ROOT CA - OBSOLETED
	`fabcf5197cdd7f458ac33832d3284021db2425fd6bea7a2e69b7486e8f51f9cc`,
	// Government of Brazil, Instituto Nacional de Tecnologia da Informação (ITI); Autoridade Certificadora Raiz Brasileira v2
	`fb47d92a9909fd4fa9bec02737543e1f3514ced747407a8d9cfa397b0915067c`,
	// Inera AB (SITHS); SITHS Root CA v1
	`fc50b26bdc4a8fdf1344cc80157ae13ac671e2706facfc0605fe34e249eb72d6`,
	// Docaposte Certinomis SAS; Certinomis - Autorité Racine
	`fcbfe2886206f72b27593c8b070297e12d769ed10ed7930705a8098effc14d17`,
	// Government of South Africa, Post Office Trust Centre; SAPO Class 2 Root CA
	`fd7cca48b745213470f503ec6e969c447fc12d4dd5aa2a7cc6c3d5abbd962b33`,
	// HALCOM d.d.; Halcom CA PO 2
	`fe7114d07a147759891ff37b4f53eb43568296bc3bf89bc12cafb186985ef28d`,
	// DigiCert; GeoTrust Global CA
	`ff856a2d251dcd88d36656f450126798cfabaade40799c722de4d2b5db36a73a`,
}
