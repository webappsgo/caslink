package store

import "testing"

func TestObservedSQLDriverSupportsRemoteDatabaseRoles(t *testing.T) {
	for _, name := range []string{
		"pgx-rebind", "pgx-srv-rebind", "pgx-usr-rebind",
		"mysql-srv-rebind", "mysql-usr-rebind",
		"sqlserver-rebind", "sqlserver-srv-rebind", "sqlserver-usr-rebind",
	} {
		t.Run(name, func(t *testing.T) {
			if driver := observedSQLDriver(name); driver == nil {
				t.Fatalf("observedSQLDriver(%q) returned nil", name)
			}
		})
	}
}
