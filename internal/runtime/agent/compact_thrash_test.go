package agent

import "testing"

func TestFoldRateWarnsOnceWhenFoldsComeBackToBack(t *testing.T) {
	var r foldRate
	for i := 0; i < 2; i++ {
		r.request()
		if r.fold() {
			t.Fatalf("warned after %d folds, want %d", i+1, foldThrashFolds)
		}
	}
	r.request()
	if !r.fold() {
		t.Fatal("three folds in three requests did not warn")
	}
	r.request()
	if r.fold() {
		t.Fatal("warned twice in one session")
	}
}

func TestFoldRateIgnoresFoldsFarApart(t *testing.T) {
	var r foldRate
	for i := 0; i < 6; i++ {
		for j := 0; j <= foldThrashSpan; j++ {
			r.request()
		}
		if r.fold() {
			t.Fatalf("fold %d warned although each was %d requests apart", i+1, foldThrashSpan+1)
		}
	}
}

func TestFoldRateResetKeepsTheWarning(t *testing.T) {
	var r foldRate
	for i := 0; i < foldThrashFolds; i++ {
		r.request()
		r.fold()
	}
	r.reset()
	if r.requests != 0 || len(r.folds) != 0 {
		t.Fatalf("reset left requests=%d folds=%v", r.requests, r.folds)
	}
	for i := 0; i < foldThrashFolds; i++ {
		r.request()
		if r.fold() {
			t.Fatal("warned again after a reset in the same session")
		}
	}
}
