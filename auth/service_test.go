package auth_test

import (
	"context"
	"testing"
	"time"

	"github.com/you/authlib/auth"
	"github.com/you/authlib/storage/memory"
)

func TestChallengeThenVerify_Succeeds(t *testing.T) {
	ctx := context.Background()

	// Arrange: in-memory stores, deterministic clock
	clk := auth.NewFixedClock(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

	stores := memory.NewStores(clk)

	svc := auth.New(auth.Config{
		Clock:      clk,
		Challenges: stores.Challenges,
		Verifiers:  auth.VerifierSet{auth.AcceptAnyProofForNow()}, // test-only verifier
		// Credentials, Keys, Risk, Audit can be nil for now if not used by this slice
	})

	// Act: start challenge
	chal, err := svc.Start(ctx, auth.StartInput{
		Username: "user@example.com",
	})
	if err != nil {
		t.Fatalf("Start() err = %v", err)
	}

	// Act: verify
	out, err := svc.Verify(ctx, auth.VerifyInput{
		ChallengeID: chal.ID,
		Proof:       []byte("whatever"),
	})
	if err != nil {
		t.Fatalf("Verify() err = %v", err)
	}

	// Assert
	if out.Subject == "" {
		t.Fatalf("expected subject to be set")
	}
	if out.Assurance == auth.AAL0 {
		t.Fatalf("expected non-zero assurance")
	}
}
