// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only
//
// Licensed under the GNU General Public License v3.0 only (GPL-3.0-only).
// You may obtain a copy of the License at
//
//     https://www.gnu.org/licenses/gpl-3.0.html
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Owner and Geographic Focus metadata derived from the Common CA Database
// (CCADB) Mozilla Included CA Certificate Report,
// https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportCSVFormat
// See NOTICE (CDLA-2.0 Permissive).
// Source snapshot: pkg/ccadb/testdata/ccadb-included-ca-certificates.csv
// Regenerate with: make ccadb-roots (from the snapshot) or
// CGO_ENABLED=0 go run pkg/ccadb/gen/roots_gen.go -fetch (download the current report).
// Generated on 2026-12-22T06:53:01Z, any modifications will be overwritten
package ccadb

// generatedAt is when this table was generated, RFC 3339 UTC.
const generatedAt = "2026-12-22T06:53:01Z"

// snapshotFetchedAt is when the CSV snapshot was downloaded from CCADB,
// RFC 3339 UTC. Only -fetch updates it; offline regeneration keeps it.
const snapshotFetchedAt = "2026-12-22T06:52:26Z"

// generatedSourceURL is the CCADB report this table was generated from.
const generatedSourceURL = "https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportCSVFormat"

// generatedSnapshotSHA256 is the SHA-256 of the CSV snapshot this table was
// generated from, lowercase hex, with CRLF line endings normalized to LF so
// the value is the same on Windows checkouts.
const generatedSnapshotSHA256 = "3a0eefc65ccd629fa504dbba6de5944ddad9e7aa580a2dadaabdc0252b4cc58b"

type generatedRoot struct {
	Owner           string
	Name            string
	GeographicFocus string
}

// generatedRoots maps a root certificate SHA-256 fingerprint, lowercase hex,
// to its CCADB metadata.
var generatedRoots = map[string]generatedRoot{
	"018e13f0772532cf809bd1b17281867283fc48c6e13be9c69812854a490c1b05": {Owner: "DigiCert", Name: "DigiCert TLS ECC P384 Root G5", GeographicFocus: "USA, Global"},
	"02ed0eb28c14da45165c566791700d6451d7fb56f0b2ab1d3b8eb070e56edff5": {Owner: "Sectigo", Name: "Entrust Root Certification Authority - EC1", GeographicFocus: "USA, UK, Global"},
	"0552e6f83fdf65e8fa9670e666df28a4e21340b510cbe52566f97c4fb94b2bd1": {Owner: "D-Trust", Name: "D-TRUST BR Root CA 2 2023", GeographicFocus: "Germany, Europe, Global"},
	"06c08d7dafd876971eb1124fe67f847ec0c7a158d3ea53cbe940e2ea9791f4c3": {Owner: "TrustAsia Technologies, Inc.", Name: "TrustAsia TLS RSA Root CA", GeographicFocus: "China, Global"},
	"08170d1aa36453901a2f959245e347db0c8d37abaabc56b81aa100dc958970db": {Owner: "D-Trust", Name: "D-TRUST EV Root CA 1 2020", GeographicFocus: "Germany, Europe, Global"},
	"098e08a91dbbf77478b96cceb89b1413a5da37b7c862606a955deb07179f4326": {Owner: "Telia Company", Name: "Telia EC TLS Root CA v3", GeographicFocus: "Finland, Sweden, Norway, Denmark, Lithuania, Estonia"},
	"0c2cd63df7806fa399ede809116b575bf87989f06518f9808c860503178baf66": {Owner: "Sectigo", Name: "COMODO Certification Authority", GeographicFocus: "USA, UK, Global"},
	"1435f225c5d252d7a21948cc3ce62aecfa88001e3dd72d1cc3555100eb372f93": {Owner: "SECOM Trust Systems Co., Ltd.", Name: "SECOM TLS RSA Root CA 2024", GeographicFocus: "Japan"},
	"1465fa205397b876faa6f0a9958e5590e40fcc7faa4fb7c2c8677521fb5fb658": {Owner: "GoDaddy", Name: "Starfield Class 2 Certification Authority", GeographicFocus: "USA, Global"},
	"1793927a0614549789adce2f8f34f7f0b66d0f3ae3a3b84d21ec15dbba4fadc7": {Owner: "Sectigo", Name: "COMODO ECC Certification Authority", GeographicFocus: "USA, UK, Global"},
	"179fbc148a3dd00fd24ea13458cc43bfa7f59c8182d783a513f6ebec100c8924": {Owner: "GlobalSign nv-sa", Name: "GlobalSign", GeographicFocus: "Belgium, Global"},
	"18ce6cfe7bf14e60b2e347b8dfe868cb31d02ebb3ada271569f50343b46db3a4": {Owner: "Amazon Trust Services", Name: "Amazon Root CA 3", GeographicFocus: "USA, Global"},
	"18f1fc7f205df8adddeb7fe007dd57e3af375a9c4d8d73546bf4f1fed1e18d35": {Owner: "DigiCert", Name: "QuoVadis Root CA 3", GeographicFocus: "USA, Global"},
	"193144f431e0fddb740717d4de926a571133884b4360d30e272913cbe660ce41": {Owner: "SwissSign AG", Name: "SwissSign RSA TLS Root CA 2022 - 1", GeographicFocus: "Switzerland - Certificate services are offered worldwide, but due to the SwissSign’s geographical location the focus is on Europe, specifically Switzerland and German, French and Italian-speaking countries."},
	"1ba5b2aa8c65401a82960118f80bec4f62304d83cec4713a19c39c011ea46db4": {Owner: "Amazon Trust Services", Name: "Amazon Root CA 2", GeographicFocus: "USA, Global"},
	"1be7abe30686b16348afd1c61b6866a0ea7f4821e67d5e8af937cf8011bc750d": {Owner: "HARICA", Name: "HARICA Client RSA Root CA 2021", GeographicFocus: "Global"},
	"1d4ca4a2ab21d0093659804fc0eb2175a617279b56a2475245c9517afeb59153": {Owner: "SSL.com", Name: "SSL.com Client RSA Root CA 2022", GeographicFocus: "USA, Global"},
	"22a2c1f7bded704cc1e701b5f408c310880fe956b5de2a4a44f99c873a25a7c8": {Owner: "SSL.com", Name: "SSL.com EV Root Certification Authority ECC", GeographicFocus: "USA, Global"},
	"22d9599234d60f1d4bc7c7e96f43fa555b07301fd475175089dafb8c25e477b3": {Owner: "Sectigo", Name: "Sectigo Public Email Protection Root E46", GeographicFocus: "USA, UK, Global"},
	"242b69742fcb1e5b2abf98898b94572187544e5b4d9911786573621f6a74b82c": {Owner: "Telia Company", Name: "Telia Root CA v2", GeographicFocus: "Finland, Sweden, Norway, Denmark, Lithuania, Estonia"},
	"2530cc8e98321502bad96f9b1fba1b099e2d299e0f4548bb914f363bc0d4531f": {Owner: "Izenpe S.A.", Name: "Izenpe.com", GeographicFocus: "Basque Country, Spain"},
	"261d7114ae5f8ff2d8c7209a9de4289e6afc9d717023d85450909199f1857cfe": {Owner: "DigitalSign - Certificadora Digital, S.A.", Name: "DIGITALSIGN GLOBAL ROOT ECDSA CA", GeographicFocus: "Portugal mostly and European Union"},
	"2cabeafe37d06ca22aba7391c0033d25982952c453647349763a3ab5ad6ccf69": {Owner: "GlobalSign nv-sa", Name: "GlobalSign", GeographicFocus: "Belgium, Global"},
	"2ce1cb0bf9d2f9e102993fbe215152c3b2dd0cabde1c68e5319b839154dbb7f5": {Owner: "GoDaddy", Name: "Starfield Root Certificate Authority - G2", GeographicFocus: "USA, Global"},
	"2e44102ab58cb85419451c8e19d9acf3662cafbc614b6a53960a30f7d0e2eb41": {Owner: "Agence Nationale de Certification Electronique", Name: "TunTrust Root CA", GeographicFocus: "Tunisia"},
	"2e7bf16cc22485a7bbe2aa8696750761b0ae39be3b2fe9d0cc6d4ef73491425c": {Owner: "SSL.com", Name: "SSL.com EV Root Certification Authority RSA R2", GeographicFocus: "USA, Global"},
	"30d0895a9a448a262091635522d1f52010b5867acae12c78ef958fd4f4389f2f": {Owner: "IdenTrust Services, LLC", Name: "IdenTrust Public Sector Root CA 1", GeographicFocus: "USA"},
	"30fbba2c32238e2a98547af97931e550428b9b3f1c8eeb6633dcfa86c5b27dd3": {Owner: "iTrusChina Co., Ltd.", Name: "vTrus ECC Root CA", GeographicFocus: "China"},
	"319af0a7729e6f89269c131ea6a3a16fcd86389fdcab3c47a4a675c161a3f974": {Owner: "GlobalSign nv-sa", Name: "GlobalSign Secure Mail Root R45", GeographicFocus: "Belgium, Global"},
	"31ad6648f8104138c738f39ea4320133393e3a18cc02296ef97c2ac9ef6731d0": {Owner: "DigiCert", Name: "DigiCert Global Root G3", GeographicFocus: "USA, Global"},
	"3417bb06cc6007da1b961c920b8ab4ce3fad820e4aa30b9acbc4a74ebdcebc65": {Owner: "SSL.com", Name: "SSL.com Root Certification Authority ECC", GeographicFocus: "USA, Global"},
	"349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d": {Owner: "Google Trust Services LLC", Name: "GTS Root R4", GeographicFocus: "Global"},
	"34d8a73ee208d9bcdb0d956520934b4e40e69482596e8b6f73c8426b010a6f48": {Owner: "Google Trust Services LLC", Name: "GTS Root R3", GeographicFocus: "Global"},
	"358df39d764af9e1b766e9c972df352ee15cfac227af6ad1d70e8e4a6edcba02": {Owner: "Microsoft Corporation", Name: "Microsoft ECC Root Certificate Authority 2017", GeographicFocus: "Global"},
	"3629e7188e00a7cb3232c4426bc84912f1218b1a9ae676c0b0abe1dbfe2182b5": {Owner: "SECOM Trust Systems Co., Ltd.", Name: "SECOM SMIME RSA Root CA 2024", GeographicFocus: "Japan"},
	"3682228d7d678b571440cf1cb34e69fb4135fd6c2a1be38e14163b711e02ae01": {Owner: "Telia Company", Name: "Telia EC Email Root CA v3", GeographicFocus: "Finland, Sweden, Norway, Denmark, Lithuania, Estonia"},
	"371a00dc0533b3721a7eeb40e8419e70799d2b0a0f2c1d80693165f7cec4ad75": {Owner: "DigiCert", Name: "DigiCert TLS RSA4096 Root G5", GeographicFocus: "USA, Global"},
	"3a0072d49ffc04e996c59aeb75991d3c340f3615d6fd4dce90ac0b3d88ead4f4": {Owner: "Taiwan-CA Inc. (TWCA)", Name: "TWCA Global Root CA G2", GeographicFocus: "Taiwan"},
	"3ae6df7e0d637a65a8c81612ec6f9a142f85a16834c10280d88e707028518755": {Owner: "Deutsche Telekom Security GmbH", Name: "Telekom Security SMIME ECC Root 2021", GeographicFocus: "Germany"},
	"3c4fb0b95ab8b30032f432b86f535fe172c185d0fd39865837cf36187fa6f428": {Owner: "Government of The Netherlands, PKIoverheid (Logius)", Name: "Staat der Nederlanden Root CA - G3", GeographicFocus: "Netherlands"},
	"3c5f81fea5fab82c64bfa2eaecafcde8e077fc8620a7cae537163df36edbf378": {Owner: "Microsec Ltd.", Name: "Microsec e-Szigno Root CA 2009", GeographicFocus: "Hungary, Europe"},
	"3e9099b5015e8f486c00bcea9d111ee721faba355a89bcf1df69561e3dc6325c": {Owner: "DigiCert", Name: "DigiCert Assured ID Root CA", GeographicFocus: "USA, Global"},
	"3f63bb2814be174ec8b6439cf08d6d56f0b7c405883a5648a334424d6b3ec558": {Owner: "Taiwan-CA Inc. (TWCA)", Name: "TWCA CYBER Root CA", GeographicFocus: "Taiwan"},
	"3f99cc474acfce4dfed58794665e478d1547739f2e780f1bb4ca9b133097d401": {Owner: "HARICA", Name: "HARICA TLS ECC Root CA 2021", GeographicFocus: "Global"},
	"40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367": {Owner: "eMudhra Technologies Limited", Name: "emSign Root CA - G1", GeographicFocus: "India, Global"},
	"41c923866ab4cad6b7ad578081582e020797a6cbdf4fff78ce8396b38937d7f5": {Owner: "OISTE", Name: "OISTE WISeKey Global Root GA CA", GeographicFocus: "Switzerland, Global"},
	"4348a0e9444c78cb265e058d5e8944b4d84f9662bd26db257f8934a443c70161": {Owner: "DigiCert", Name: "DigiCert Global Root CA", GeographicFocus: "USA, Global"},
	"436472c1009a325c54f1a5bbb5468a7baeeccbe05de5f099cb70d3fe41e13c16": {Owner: "TrustAsia Technologies, Inc.", Name: "TrustAsia SMIME ECC Root CA", GeographicFocus: "China, Global"},
	"43df5774b03e7fef5fe40d931a7bedf1bb2e6b42738c4e6d3841103d3aa7f339": {Owner: "Sectigo", Name: "Entrust Root Certification Authority - G2", GeographicFocus: "USA, UK, Global"},
	"44b545aa8a25e65a73ca15dc27fc36d24c1cb9953a066539b11582dc487b4833": {Owner: "HARICA", Name: "Hellenic Academic and Research Institutions ECC RootCA 2015", GeographicFocus: "Global"},
	"45140b3247eb9cc8c5b4f0d7b53091f73292089e6e5a63e2749dd3aca9198eda": {Owner: "GoDaddy", Name: "Go Daddy Root Certificate Authority - G2", GeographicFocus: "USA, Global"},
	"46edc3689046d53a453fb3104ab80dcaec658b2660ea1629dd7e867990648716": {Owner: "Government of Turkey, Kamu Sertifikasyon Merkezi (Kamu SM)", Name: "TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1", GeographicFocus: "Turkey"},
	"48e1cf9e43b688a51044160f46d773b8277fe45beaad0e4df90d1974382fea99": {Owner: "LAWtrust", Name: "LAWtrust Root CA2 (4096)", GeographicFocus: "South Africa"},
	"49e7a442acf0ea6287050054b52564b650e4f49e42e348d6aa38e039e957b1c1": {Owner: "D-Trust", Name: "D-TRUST Root Class 3 CA 2 2009", GeographicFocus: "Germany, Europe, Global"},
	"4b009c1034494f9ab56bba3ba1d62731fc4d20d8955adcec10a925607261e338": {Owner: "Cybertrust Japan / JCSI", Name: "SecureSign Root CA14", GeographicFocus: "Japan"},
	"4c1ccd24f17e950fc18536b33cafe32293cfc33e8467b41e1c693055d7f513bf": {Owner: "Cybertrust Japan / JCSI", Name: "SecureSign Root CA16", GeographicFocus: "Japan"},
	"4fa3126d8d3a11d1c4855a4f807cbad6cf919d3a5a88b03bea2c6372d93c40c9": {Owner: "GlobalSign nv-sa", Name: "GlobalSign Root R46", GeographicFocus: "Belgium, Global"},
	"4ff460d54b9c86dabfbcfc5712e0400d2bed3fbc4d4fbdaa86e06adcd2a9ad7a": {Owner: "Sectigo", Name: "USERTrust ECC Certification Authority", GeographicFocus: "USA, UK, Global"},
	"513b2cecb810d4cde5dd85391adfc6c2dd60d87bb736d2b521484aa47a0ebef6": {Owner: "SECOM Trust Systems Co., Ltd.", Name: "Security Communication RootCA2", GeographicFocus: "Japan"},
	"52f0e1c4e58ec629291b60317f074671b85d7ea80d5b07273463534b32b40234": {Owner: "Sectigo", Name: "COMODO RSA Certification Authority", GeographicFocus: "USA, UK, Global"},
	"552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988": {Owner: "DigiCert", Name: "DigiCert Trusted Root G4", GeographicFocus: "USA, Global"},
	"554153b13d2cf9ddb753bfbe1a4e0ae08d0aa4187058fe60a2b862b2e4b87bcb": {Owner: "Government of Spain, Fábrica Nacional de Moneda y Timbre (FNMT)", Name: "AC RAIZ FNMT-RCM SERVIDORES SEGUROS", GeographicFocus: "Spain"},
	"55926084ec963a64b96e2abe01ce0ba86a64fbfebcc7aab5afc155b37fd76066": {Owner: "Actalis", Name: "Actalis Authentication Root CA", GeographicFocus: "Italy"},
	"568d6905a2c88708a4b3025190edcfedb1974a606a13c6e5290fcb2ae63edab5": {Owner: "Amazon Trust Services", Name: "Starfield Services Root Certificate Authority - G2", GeographicFocus: "USA, Global"},
	"574df6931e278039667b720afdc1600fc27eb66dd3092979fb73856487212882": {Owner: "BEIJING CERTIFICATE AUTHORITY Co., Ltd.", Name: "BJCA Global Root CA2", GeographicFocus: "China"},
	"578af4ded0853f4e5998db4aeaf9cbea8d945f60b620a38d1a3c13b2bc7ba8e1": {Owner: "Deutsche Telekom Security GmbH", Name: "Telekom Security TLS ECC Root 2020", GeographicFocus: "Germany"},
	"57de0583efd2b26e0361da99da9df4648def7ee8441c3b728afa9bcde0f9b26a": {Owner: "Autoridad de Certificacion Firmaprofesional", Name: "Autoridad de Certificacion Firmaprofesional CIF A62634068", GeographicFocus: "Spain"},
	"59769007f7685d0fcd50872f9f95d5755a5b2b457d81f3692b610a98672f0e1b": {Owner: "Taiwan-CA Inc. (TWCA)", Name: "TWCA Global Root CA", GeographicFocus: "Taiwan"},
	"5a2fc03f0c83b090bbfa40604b0988446c7636183df9846e17101a447fb8efd6": {Owner: "Government of Hong Kong (SAR), Hongkong Post, Certizen", Name: "Hongkong Post Root CA 3", GeographicFocus: "Hong Kong (SAR), China"},
	"5b0c502a7d963ba55217396fda9b3dc78171000aeeff42cecc3a20a7938163e8": {Owner: "Telia Company", Name: "Telia RSA Email Root CA v3", GeographicFocus: "Finland, Sweden, Norway, Denmark, Lithuania, Estonia"},
	"5c58468d55f58e497e743982d2b50010b6d165374acf83a7d4a32db768c4408e": {Owner: "Asseco Data Systems S.A.", Name: "Certum Trusted Network CA", GeographicFocus: "Poland, Global"},
	"5cbf6fb81fd417ea4128cd6f8172a3c9402094f74ab2ed3a06b4405d04f30b19": {Owner: "GlobalSign nv-sa", Name: "GlobalSign Secure Mail Root E45", GeographicFocus: "Belgium, Global"},
	"5cc3d78e4e1d5e45547a04e6873e64f90cf9536d1ccc2ef800f355c4c5fd70fd": {Owner: "China Financial Certification Authority (CFCA)", Name: "CFCA EV ROOT", GeographicFocus: "China"},
	"5d56499be4d2e08bcfcad08a3e38723d50503bde706948e42f55603019e528ae": {Owner: "IdenTrust Services, LLC", Name: "IdenTrust Commercial Root CA 1", GeographicFocus: "USA"},
	"62dd0be9b9f50a163ea0f8e75c053b1eca57ea55c8688f647c6881f2c8357b95": {Owner: "SwissSign AG", Name: "SwissSign Gold CA - G2", GeographicFocus: "Switzerland - Certificate services are offered worldwide, but due to the SwissSign’s geographical location the focus is on Europe, specifically Switzerland and German, French and Italian-speaking countries."},
	"657cfe2fa73faa38462571f332a2363a46fce7020951710702cdfbb6eeda3305": {Owner: "certSIGN", Name: "certSIGN ROOT CA G2", GeographicFocus: "Romania"},
	"69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470": {Owner: "Internet Security Research Group", Name: "ISRG Root X2", GeographicFocus: "Global"},
	"6ab2ab75f51cb4f4f0156203fbf6f646232f514be059f62833308b82b4d72db1": {Owner: "SECOM Trust Systems Co., Ltd.", Name: "SECOM TLS ECC Root CA 2024", GeographicFocus: "Japan"},
	"6b328085625318aa50d173c98d8bda09d57e27413d114cf787a0f5d06c030cf6": {Owner: "Asseco Data Systems S.A.", Name: "Certum EC-384 CA", GeographicFocus: "Poland, Global"},
	"6b9c08e86eb0f767cfad65cd98b62149e5494a67f5845e7bd1ed019f27b86bd6": {Owner: "OISTE", Name: "OISTE WISeKey Global Root GB CA", GeographicFocus: "Switzerland, Global"},
	"6c61dac3a2def031506be036d2a6fe401994fbd13df9c8d466599274c446ec98": {Owner: "NETLOCK", Name: "NetLock Arany (Class Gold) Főtanúsítvány", GeographicFocus: "Hungary"},
	"6dc47172e01cbcb0bf62580d895fe2b8ac9ad4f873801e0c10b9c837d21eb177": {Owner: "Sectigo", Name: "Entrust.net Certification Authority (2048)", GeographicFocus: "USA, UK, Global"},
	"7431e5f4c3c1ce4690774f0b61e05440883ba9a01ed00ba6abd7806ed3b118cf": {Owner: "DigiCert", Name: "DigiCert High Assurance EV Root CA", GeographicFocus: "USA, Global"},
	"77b82cd8644c4305f7acc5cb156b45675004033d51c60c6202a8e0c33467d3a0": {Owner: "Certainly LLC", Name: "Certainly Root R1", GeographicFocus: "Global"},
	"78833a783bb2986c254b9370d3c20e5eba8fa7840cbf63fe17297a0b0119685e": {Owner: "Atos", Name: "Atos TrustedRoot Root CA RSA G2 2020", GeographicFocus: "Germany, Europe"},
	"78a656344f947e9cc0f734d9053d32f6742086b6b9cd2cae4fae1a2e4efde048": {Owner: "Deutsche Telekom Security GmbH", Name: "Telekom Security SMIME RSA Root 2023", GeographicFocus: "Germany"},
	"7bb647a62aeeac88bf257aa522d01ffea395e0ab45c73f93f65654ec38f25a06": {Owner: "Sectigo", Name: "Sectigo Public Server Authentication Root R46", GeographicFocus: "USA, UK, Global"},
	"7d05ebb682339f8c9451ee094eebfefa7953a114edb2f44949452fab7d2fc185": {Owner: "DigiCert", Name: "DigiCert Assured ID Root G2", GeographicFocus: "USA, Global"},
	"7e37cb8b4c47090cab36551ba6f45db840680fba166a952db100717f43053fc2": {Owner: "DigiCert", Name: "DigiCert Assured ID Root G3", GeographicFocus: "USA, Global"},
	"81a9088ea59fb364c548a6f85559099b6f0405efbf18e5324ec9f457ba00112f": {Owner: "Atos", Name: "Atos TrustedRoot Root CA RSA TLS 2021", GeographicFocus: "Germany, Europe"},
	"82bd5d851acf7f6e1ba7bfcbc53030d0e7bc3c21df772d858cab41d199bdf595": {Owner: "DigitalSign - Certificadora Digital, S.A.", Name: "DIGITALSIGN GLOBAL ROOT RSA CA", GeographicFocus: "Portugal mostly and European Union"},
	"8560f91c3624daba9570b5fea0dbe36ff11a8323be9486854fb3f34a5571198d": {Owner: "OISTE", Name: "OISTE WISeKey Global Root GC CA", GeographicFocus: "Switzerland, Global"},
	"85666a562ee0be5ce925c1d8890a6f76a87ec16d4d7d5f29ea7419cf20123b69": {Owner: "SSL.com", Name: "SSL.com Root Certification Authority RSA", GeographicFocus: "USA, Global"},
	"85a0dd7dd720adb7ff05f83d542b209dc7ff4528f7d677b18389fea5e5c49e86": {Owner: "DigiCert", Name: "QuoVadis Root CA 2", GeographicFocus: "USA, Global"},
	"88ef81de202eb018452e43f864725cea5fbd1fc2d9d205730709c5d8b8690f46": {Owner: "DigiCert", Name: "QuoVadis Root CA 3 G3", GeographicFocus: "USA, Global"},
	"88f438dcf8ffd1fa8f429115ffe5f82ae1e06e0c70c375faad717b34a49e7265": {Owner: "NAVER Cloud Trust Services", Name: "NAVER Global Root Certification Authority", GeographicFocus: "South Korea"},
	"8a71de6559336f426c26e53880d00d88a18da4c6a91f0dcb6194e206c5c96387": {Owner: "iTrusChina Co., Ltd.", Name: "vTrus Root CA", GeographicFocus: "China"},
	"8a866fd1b276b57e578e921c65828a2bed58e9f2f288054134b7f1f4bfc9cc74": {Owner: "DigiCert", Name: "QuoVadis Root CA 1 G3", GeographicFocus: "USA, Global"},
	"8d25cd97229dbf70356bda4eb3cc734031e24cf00fafcfd32dc76eb5841c7ea8": {Owner: "Google Trust Services LLC", Name: "GTS Root R2", GeographicFocus: "Global"},
	"8dd4b5373cb0de36769c12339280d82746b3aa6cd426e797a31babe4279cf00b": {Owner: "HARICA", Name: "HARICA Client ECC Root CA 2021", GeographicFocus: "Global"},
	"8e8221b2e7d4007836a1672f0dcc299c33bc07d316f132fa1a206d587150f1ce": {Owner: "D-Trust", Name: "D-TRUST EV Root CA 2 2023", GeographicFocus: "Germany, Europe, Global"},
	"8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e": {Owner: "Amazon Trust Services", Name: "Amazon Root CA 1", GeographicFocus: "USA, Global"},
	"8faf7d2e2cb4709bb8e0b33666bf75a5dd45b5de480f8ea8d4bfe6bebc17f2ed": {Owner: "SSL.com", Name: "SSL.com TLS RSA Root CA 2022", GeographicFocus: "USA, Global"},
	"8fe4fb0af93a4d0d67db0bebb23e37c71bf325dcbcdd240ea04daf58b47e1840": {Owner: "DigiCert", Name: "QuoVadis Root CA 2 G3", GeographicFocus: "USA, Global"},
	"90370d3efa88bf58c30105ba25104a358460a7fa52dfc2011df233a0f417912a": {Owner: "DigiCert", Name: "DigiCert SMIME RSA4096 Root G5", GeographicFocus: "USA, Global"},
	"91e2f5788d5810eba7ba58737de1548a8ecacd014598bc0b143e041b17052552": {Owner: "Deutsche Telekom Security GmbH", Name: "T-TeleSec GlobalRoot Class 2", GeographicFocus: "Germany"},
	"96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6": {Owner: "Internet Security Research Group", Name: "ISRG Root X1", GeographicFocus: "Global"},
	"9a12c392bfe57891a0c545309d4d9fd567e480cb613d6342278b195c79a7931f": {Owner: "SwissSign AG", Name: "SwissSign RSA SMIME Root CA 2022 - 1", GeographicFocus: "Switzerland - Certificate services are offered worldwide, but due to the SwissSign’s geographical location the focus is on Europe, specifically Switzerland and German, French and Italian-speaking countries."},
	"9a6ec012e1a7da9dbe34194d478ad7c0db1822fb071df12981496ed104384113": {Owner: "Government of Spain, Autoritat de Certificació de la Comunitat Valenciana (ACCV)", Name: "ACCVRAIZ1", GeographicFocus: "Valencia region of Spain"},
	"9ae36232a5189ffddb353dfd26520c015395d22777dac59db57b98c089a651e6": {Owner: "OISTE", Name: "OISTE Server Root RSA G1", GeographicFocus: "Switzerland, Global"},
	"9bea11c976fe014764c1be56a6f914b5a560317abd9988393382e5161aa0493c": {Owner: "Shanghai Electronic Certification Authority Co., Ltd.", Name: "UCA Global G2 Root", GeographicFocus: "China"},
	"a040929a02ce53b4acf4f2ffc6981ce4496f755e6d45fe0b2a692bcd52523f36": {Owner: "HARICA", Name: "Hellenic Academic and Research Institutions RootCA 2015", GeographicFocus: "Global"},
	"a1339d33281a0b56e557d3d32b1ce7f9367eb094bd5fa72a7e5004c8ded7cafe": {Owner: "Krajowa Izba Rozliczeniowa S.A. (KIR)", Name: "SZAFIR ROOT CA2", GeographicFocus: "Poland"},
	"a1a86d04121eb87f027c66f53303c28e5739f943fc84b38ad6af009035dd9457": {Owner: "D-Trust", Name: "D-TRUST Root CA 3 2013", GeographicFocus: "Germany, Europe, Global"},
	"ad7dd58d03aedb22a30b5084394920ce12230c2d8017ad9b81ab04079bdd026b": {Owner: "SSL.com", Name: "SSL.com Client ECC Root CA 2022", GeographicFocus: "USA, Global"},
	"b085d70b964f191a73e4af0d54ae7a0e07aafdaf9b71dd0862138ab7325a24a2": {Owner: "Google Trust Services LLC", Name: "GlobalSign", GeographicFocus: "Global"},
	"b2fae53e14ccd7ab9212064701ae279c1d8988facb775fa8a008914e663988a8": {Owner: "Atos", Name: "Atos TrustedRoot Root CA ECC TLS 2021", GeographicFocus: "Germany, Europe"},
	"b4585f22e4ac756a4e8612a1361c5d9d031a93fd84febb778fa3068b0fc42dc2": {Owner: "Certainly LLC", Name: "Certainly Root E1", GeographicFocus: "Global"},
	"b49141502d00663d740f2e7ec340c52800962666121a36d09cf7dd2b90384fb4": {Owner: "Microsec Ltd.", Name: "e-Szigno TLS Root CA 2023", GeographicFocus: "Hungary, Europe"},
	"b676f2eddae8775cd36cb0f63cd1d4603961f49e6265ba013a2f0307b6d0b804": {Owner: "Asseco Data Systems S.A.", Name: "Certum Trusted Network CA 2", GeographicFocus: "Poland, Global"},
	"be4b56cb5056c0136a526df444508daa36a0b54f42e4ac38f72af470e479654c": {Owner: "TrustAsia Technologies, Inc.", Name: "TrustAsia Global Root CA G4", GeographicFocus: "China, Global"},
	"beb00b30839b9bc32c32e4447905950641f26421b15ed089198b518ae2ea1b99": {Owner: "Microsec Ltd.", Name: "e-Szigno Root CA 2017", GeographicFocus: "Hungary, Europe"},
	"bfd88fe1101c41ae3e801bf8be56350ee9bad1a6b9bd515edc5c6d5b8711ac44": {Owner: "Taiwan-CA Inc. (TWCA)", Name: "TWCA Root Certification Authority", GeographicFocus: "Taiwan"},
	"bfff8fd04433487d6a8aa60c1a29767a9fc2bbb05e420f713a13b992891d3893": {Owner: "Global Digital Cybersecurity Authority Co., Ltd. (Formerly Guang Dong Certificate Authority (GDCA))", Name: "GDCA TrustAUTH R5 ROOT", GeographicFocus: "China"},
	"c0076b9ef0531fb1a656d67c4ebe97cd5dbaa41ef44598acc2489878c92d8711": {Owner: "TrustAsia Technologies, Inc.", Name: "TrustAsia TLS ECC Root CA", GeographicFocus: "China, Global"},
	"c32ffd9f46f936d16c3673990959434b9ad60aafbb9e7cf33654f144cc1ba143": {Owner: "SSL.com", Name: "SSL.com TLS ECC Root CA 2022", GeographicFocus: "USA, Global"},
	"c3846bf24b9e93ca64274c0ec67c1ecc5e024ffcacd2d74019350e81fe546ae4": {Owner: "GoDaddy", Name: "Go Daddy Class 2 Certification Authority", GeographicFocus: "USA, Global"},
	"c741f70f4b2a8d88bf2e71c14122ef53ef10eba0cfa5e64cfa20f418853073e0": {Owner: "Microsoft Corporation", Name: "Microsoft RSA Root Certificate Authority 2017", GeographicFocus: "Global"},
	"c7796beb62c101bb143d262a7c96a0c6168183223ef50d699632d86e03b8cc9b": {Owner: "TrustAsia Technologies, Inc.", Name: "TrustAsia SMIME RSA Root CA", GeographicFocus: "China, Global"},
	"c90f26f0fb1b4018b22227519b5ca2b53e2ca5b3be5cf18efe1bef47380c5383": {Owner: "Sectigo", Name: "Sectigo Public Server Authentication Root E46", GeographicFocus: "USA, UK, Global"},
	"cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f": {Owner: "DigiCert", Name: "DigiCert Global Root G2", GeographicFocus: "USA, Global"},
	"cbb522d7b7f127ad6a0113865bdf1cd4102e7d0759af635a7cf4720dc963c53b": {Owner: "GlobalSign nv-sa", Name: "GlobalSign", GeographicFocus: "Belgium, Global"},
	"cbb9c44d84b8043e1050ea31a69f514955d7bfd2e2c6b49301019ad61d9f5058": {Owner: "GlobalSign nv-sa", Name: "GlobalSign Root E46", GeographicFocus: "Belgium, Global"},
	"d02a0f994a868c66395f2e7a880df509bd0c29c96de16015a0fd501eda4f96a9": {Owner: "OISTE", Name: "OISTE Client Root RSA G1", GeographicFocus: "Switzerland, Global"},
	"d13db1294c45ebc6fc86c6bbf69fa29bdfe692dff7c713c243c7a956c6a2284c": {Owner: "Telia Company", Name: "Telia RSA TLS Root CA v3", GeographicFocus: "Finland, Sweden, Norway, Denmark, Lithuania, Estonia"},
	"d43af9b35473755c9684fc06d7d8cb70ee5c28e773fb294eb41ee71722924d24": {Owner: "Shanghai Electronic Certification Authority Co., Ltd.", Name: "UCA Extended Validation Root", GeographicFocus: "China"},
	"d48d3d23eedb50a459e55197601c27774b9d7b18c94d5a059511a10250b93168": {Owner: "Certigna", Name: "Certigna Root CA", GeographicFocus: "France, Europe"},
	"d5917a7791eb7cf20a2e57eb98284a67b28a57e89182da53d546678c9fde2b4f": {Owner: "Sectigo", Name: "Sectigo Public Email Protection Root R46", GeographicFocus: "USA, UK, Global"},
	"d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4": {Owner: "Sectigo", Name: "AAA Certificate Services", GeographicFocus: "USA, UK, Global"},
	"d8e0febc1db2e38d00940f37d27d41344d993e734b99d5656d9778d4d8143624": {Owner: "Asseco Data Systems S.A.", Name: "Certum CA", GeographicFocus: "Poland, Global"},
	"d92c171f5cf890ba428019292927fe22f3207fd2b54449cb6f675af4922146e2": {Owner: "D-Trust", Name: "D-Trust SBR Root CA 1 2022", GeographicFocus: "Germany, Europe, Global"},
	"d947432abde7b7fa90fc2e6b59101b1280e0e1c7e4e40fa3c6887fff57a7f4cf": {Owner: "Google Trust Services LLC", Name: "GTS Root R1", GeographicFocus: "Global"},
	"d95d0e8eda79525bf9beb11b14d2100d3294985f0c62d9fabd9cd999eccb7b1d": {Owner: "HARICA", Name: "HARICA TLS RSA Root CA 2021", GeographicFocus: "Global"},
	"d9a32485a8cca85539cef12fffff711378a17851d73da2732ab4302d763bd62b": {Owner: "OISTE", Name: "OISTE Client Root ECC G1", GeographicFocus: "Switzerland, Global"},
	"db3517d1f6732a2d5ab97c533ec70779ee3270a62fb4ac4238372460e6f01e88": {Owner: "Sectigo", Name: "Entrust Root Certification Authority - G4", GeographicFocus: "USA, UK, Global"},
	"dba84dd7ef622d485463a90137ea4d574df8550928f6afa03b4d8b1141e636cc": {Owner: "D-Trust", Name: "D-Trust SBR Root CA 2 2022", GeographicFocus: "Germany, Europe, Global"},
	"e0d3226aeb1163c2e48ff9be3b50b4c6431be7bb1eacc5c36b5d5ec509039a08": {Owner: "TrustAsia Technologies, Inc.", Name: "TrustAsia Global Root CA G3", GeographicFocus: "China, Global"},
	"e23d4a036d7b70e9f595b1422079d2b91edfbb1fb651a0633eaa8a9dc5f80703": {Owner: "Disig, a.s.", Name: "CA Disig Root R2", GeographicFocus: "Slovak Republic"},
	"e35d28419ed02025cfa69038cd623962458da5c695fbdea3c22b0bfb25897092": {Owner: "Amazon Trust Services", Name: "Amazon Root CA 4", GeographicFocus: "USA, Global"},
	"e38655f4b0190c84d3b3893d840a687e190a256d98052f159e6d4a39f589a6eb": {Owner: "Atos", Name: "Atos TrustedRoot Root CA ECC G2 2020", GeographicFocus: "Germany, Europe"},
	"e3b6a2db2ed7ce48842f7ac53241c7b71d54144bfb40c11f3f1d0b42f5eea12d": {Owner: "Certigna", Name: "Certigna", GeographicFocus: "France, Europe"},
	"e59aaa816009c22bff5b25bad37df306f049797c1f81d85ab089e657bd8f0044": {Owner: "D-Trust", Name: "D-TRUST BR Root CA 1 2020", GeographicFocus: "Germany, Europe, Global"},
	"e74fbda55bd564c473a36b441aa799c8a68e077440e8288b9fa1e50e4bbaca11": {Owner: "SECOM Trust Systems Co., Ltd.", Name: "Security Communication ECC RootCA1", GeographicFocus: "Japan"},
	"e778f0f095fe843729cd1a0082179e5314a9c291442805e1fb1d8fb6b8886c3a": {Owner: "Cybertrust Japan / JCSI", Name: "SecureSign Root CA15", GeographicFocus: "Japan"},
	"e793c9b02fd8aa13e21c31228accb08119643b749c898964b1746d46c3d4cbd2": {Owner: "Sectigo", Name: "USERTrust RSA Certification Authority", GeographicFocus: "USA, UK, Global"},
	"e8e8176536a60cc2c4e10187c3befca20ef263497018f566d5bea0f94d0c111b": {Owner: "DigiCert", Name: "DigiCert SMIME ECC P384 Root G5", GeographicFocus: "USA, Global"},
	"ebc5570c29018c4d67b1aa127baf12f703b4611ebc17b7dab5573894179b93fa": {Owner: "Government of Spain, Fábrica Nacional de Moneda y Timbre (FNMT)", Name: "AC RAIZ FNMT-RCM", GeographicFocus: "Spain"},
	"ebd41040e4bb3ec742c9e381d31ef2a41a48b6685c96e7cef3c1df6cd4331c99": {Owner: "GlobalSign nv-sa", Name: "GlobalSign Root CA", GeographicFocus: "Belgium, Global"},
	"eec5496b988ce98625b934092eec2908bed0b0f316c2d4730c84eaf1f3d34881": {Owner: "D-Trust", Name: "D-TRUST Root Class 3 CA 2 EV 2009", GeographicFocus: "Germany, Europe, Global"},
	"eec997c0c30f216f7e3b8b307d2bae42412d753fc8219dafd1520b2572850f49": {Owner: "OISTE", Name: "OISTE Server Root ECC G1", GeographicFocus: "Switzerland, Global"},
	"efc65cadbb59adb6efe84da22311b35624b71b3b1ea0da8b6655174ec8978646": {Owner: "Deutsche Telekom Security GmbH", Name: "Telekom Security TLS RSA Root 2023", GeographicFocus: "Germany"},
	"f015ce3cc239bfef064be9f1d2c417e1a0264a0a94be1f0c8d121864eb6949cc": {Owner: "Chunghwa Telecom", Name: "HiPKI Root CA - G1", GeographicFocus: "Taiwan"},
	"f356bea244b7a91eb35d53ca9ad7864ace018e2d35d5f8f96ddf68a6f41aa474": {Owner: "Atos", Name: "Atos TrustedRoot 2011", GeographicFocus: "Germany, Europe"},
	"f3896f88fe7c0a882766a7fa6ad2749fb57a7f3e98fb769c1fa7b09c2c44d5ae": {Owner: "BEIJING CERTIFICATE AUTHORITY Co., Ltd.", Name: "BJCA Global Root CA1", GeographicFocus: "China"},
	"fb8fec759169b9106b1e511644c618c51304373f6c0643088d8beffd1b997599": {Owner: "Autoridad de Certificación (ANF AC)", Name: "ANF Secure Server Root CA", GeographicFocus: "Mainly Spain, European Union"},
	"fd73dad31c644ff1b43bef0ccdda96710b9cd9875eca7e31707af3e96d522bbd": {Owner: "Deutsche Telekom Security GmbH", Name: "T-TeleSec GlobalRoot Class 3", GeographicFocus: "Germany"},
	"fe7696573855773e37a95e7ad4d9cc96c30157c15d31765ba9b15704e1ae78fd": {Owner: "Asseco Data Systems S.A.", Name: "Certum Trusted Root CA", GeographicFocus: "Poland, Global"},
}
