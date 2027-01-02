package store

import "testing"

func TestOrderResetOpenTargetsUsesConfiguredOrderForPromotionTie(t *testing.T) {
	targets := []resetOpenTarget{
		{member: "primary"},
		{member: "2.postgres"},
		{member: "1.mysql"},
	}
	states := []ResetDatabaseState{
		{Promotion: `{"member":"2.postgres","epoch":4}`},
		{Promotion: `{"member":"1.mysql","epoch":4}`},
		{},
	}
	if err := orderResetOpenTargets(targets, states); err != nil {
		t.Fatalf("order promoted target: %v", err)
	}
	if targets[0].member != "2.postgres" {
		t.Fatalf("first reset target = %q, want promoted member", targets[0].member)
	}
}
