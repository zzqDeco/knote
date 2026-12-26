package controlstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPostgresStoreContract(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("KNOTE_TEST_POSTGRES_URL"))
	if dsn == "" {
		t.Skip("KNOTE_TEST_POSTGRES_URL not set; skipping live PostgreSQL contract suite")
	}
	uniqueSuffix := fmt.Sprintf("pg_%d", time.Now().UTC().UnixNano())
	scope := Scope{
		TenantID:        "tenant-" + uniqueSuffix,
		KnowledgeBaseID: "KB_" + uniqueSuffix,
		OrganizationID:  "org-" + uniqueSuffix,
	}
	RunStoreContractSuite(t, func(t *testing.T) Store {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		s, err := Open(ctx, dsn)
		if err != nil {
			t.Fatalf("Open(postgres): %v", err)
		}
		return s
	}, scope)
}

func TestOpenInvalidDSNs(t *testing.T) {
	ctx := context.Background()
	if _, err := Open(ctx, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty DSN err = %v, want ErrInvalidInput", err)
	}
	if _, err := Open(ctx, "mysql://localhost/db"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unsupported scheme err = %v, want ErrInvalidInput", err)
	}
	if _, err := NewPostgresStore(ctx, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty postgres DSN err = %v, want ErrInvalidInput", err)
	}
}
