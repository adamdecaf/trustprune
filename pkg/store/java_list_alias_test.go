// Copyright 2026 Adam Shannon
//
// SPDX-License-Identifier: GPL-3.0-only

package store

import "testing"

func TestJavaListAliasKeepsCommasInAlias(t *testing.T) {
	cases := map[string]string{
		"verisignclass2g2ca [jdk], Aug 25, 2016, trustedCertEntry,":                                           "verisignclass2g2ca [jdk]",
		"c_de,o_atos,cn_atos_trustedroot_root_ca_ecc_tls_2021 [jdk], Dec 30, 2026, trustedCertEntry, ":        "c_de,o_atos,cn_atos_trustedroot_root_ca_ecc_tls_2021 [jdk]",
		"cn_ac_raiz_fnmtrcm_servidores_seguros,ou_ceres,o_fnmtrcm,c_es [jdk], Dec 1, 2026, trustedCertEntry,": "cn_ac_raiz_fnmtrcm_servidores_seguros,ou_ceres,o_fnmtrcm,c_es [jdk]",
		"myalias, Jan 2, 2020, PrivateKeyEntry,":                                                              "myalias",
	}
	for in, want := range cases {
		if got := javaListAlias(in); got != want {
			t.Errorf("javaListAlias(%q) = %q, want %q", in, got, want)
		}
	}
}
