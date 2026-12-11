package mysql

import (
	"strings"
	"testing"

	"github.com/HumptyDumpty101/dbclutch/internal/profiles"
)

func TestDirectAccount(t *testing.T) {
	cases := []struct {
		actor, login, username string
		want                   bool
	}{
		{"operator@db-client.example", "operator@db-client.example", "operator", true},
		{"operator@192.0.2.10", "operator@db-client.example", "operator", true},
		{"tenant@operator@%", "tenant@operator@192.0.2.10", "tenant@operator", true},
		{"@%", "operator@192.0.2.10", "operator", false},
		{"other@%", "operator@192.0.2.10", "operator", false},
		{"operator@''", "operator@192.0.2.10", "operator", false},
	}
	for _, tc := range cases {
		if got := directAccount(tc.actor, tc.login, tc.username); got != tc.want {
			t.Errorf("actor %q and login %q = %t, want %t", tc.actor, tc.login, got, tc.want)
		}
	}
}

func TestDirectGrantProofUsesLiteralKeyAndRejectsShadows(t *testing.T) {
	for _, tc := range []struct {
		name, exactKey, matchesOther string
		caseMode                     int
		partialRevokes               bool
	}{
		{"pattern mode", `Fixture\_Db`, " LIKE BINARY Db ESCAPE _utf8mb4 0x5c", 0, false},
		{"pattern case folding", `fixture\_db`, " LIKE BINARY LOWER(Db) ESCAPE _utf8mb4 0x5c", 2, false},
		{"partial revokes", "fixture_db", "BINARY LOWER(Db) = " + sqlHex("fixture_db"), 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := catalog{
				identity: profiles.MySQLIdentity{Database: "Fixture_Db", LowerCaseTableNames: tc.caseMode},
				actor:    "team@operator@db-client.example", partialRevokes: tc.partialRevokes,
			}
			got := state.grants(false)
			for _, fragment := range []string{
				"BINARY TABLE_SCHEMA = " + sqlHex(tc.exactKey),
				"BINARY GRANTEE = " + sqlHex("'team@operator'@'db-client.example'"),
				"BINARY LOWER(Host) = " + sqlHex("db-client.example"),
				"FROM mysql.db WHERE (BINARY User = " + sqlHex("team@operator") + " OR User = '')",
				tc.matchesOther,
			} {
				if !strings.Contains(got, fragment) {
					t.Errorf("grant proof lacks %q", fragment)
				}
			}
			restore := state.grants(true)
			for _, fragment := range []string{
				"BINARY TABLE_SCHEMA = " + sqlHex(tc.exactKey),
				"(SELECT COUNT(User) FROM mysql.user WHERE BINARY User = " + sqlHex("team@operator") + ") = 1",
				"FROM mysql.db WHERE (BINARY User = " + sqlHex("team@operator") + " OR User = '') AND NOT (",
			} {
				if !strings.Contains(restore, fragment) {
					t.Errorf("restore grant proof lacks %q", fragment)
				}
			}
			if strings.Contains(restore, tc.matchesOther) || strings.Contains(got, "mysql.user") {
				t.Fatal("restore must check all schema grant keys and backup must require only mysql.db")
			}
		})
	}
}
