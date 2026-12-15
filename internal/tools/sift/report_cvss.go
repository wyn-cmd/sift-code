package sift

import (
	"fmt"
	"math"
	"strings"
)

// CVSSScore is a CVSS v3.x base score computed from a vector.
type CVSSScore struct {
	Vector   string
	Score    float64
	Severity string
}

var cvssWeights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"UI": {"N": 0.85, "R": 0.62},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

// ParseCVSS computes the base score of a CVSS:3.0 or CVSS:3.1 vector. The
// score comes from the formula, never from the model, so a stated severity
// cannot drift from the metrics it claims to summarise.
func ParseCVSS(vector string) (CVSSScore, error) {
	vector = strings.TrimSpace(vector)
	parts := strings.Split(vector, "/")
	if len(parts) != 9 || (parts[0] != "CVSS:3.1" && parts[0] != "CVSS:3.0") {
		return CVSSScore{}, fmt.Errorf("%q is not a CVSS:3.1 base vector with the eight base metrics (AV AC PR UI S C I A)", vector)
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok || m[k] != "" {
			return CVSSScore{}, fmt.Errorf("%q: malformed or repeated metric %q", vector, p)
		}
		m[k] = v
	}
	for _, k := range []string{"AV", "AC", "UI", "C", "I", "A"} {
		if _, ok := cvssWeights[k][m[k]]; !ok {
			return CVSSScore{}, fmt.Errorf("%q: %s must be one of the values CVSS defines, got %q", vector, k, m[k])
		}
	}
	if m["S"] != "U" && m["S"] != "C" {
		return CVSSScore{}, fmt.Errorf("%q: S must be U or C", vector)
	}
	changed := m["S"] == "C"
	pr, ok := map[string][2]float64{"N": {0.85, 0.85}, "L": {0.62, 0.68}, "H": {0.27, 0.5}}[m["PR"]]
	if !ok {
		return CVSSScore{}, fmt.Errorf("%q: PR must be N, L or H", vector)
	}
	prw := pr[0]
	if changed {
		prw = pr[1]
	}
	w := func(k string) float64 { return cvssWeights[k][m[k]] }
	iss := 1 - (1-w("C"))*(1-w("I"))*(1-w("A"))
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	expl := 8.22 * w("AV") * w("AC") * prw * w("UI")
	score := 0.0
	switch {
	case impact <= 0:
	case changed:
		score = cvssRoundUp(math.Min(1.08*(impact+expl), 10))
	default:
		score = cvssRoundUp(math.Min(impact+expl, 10))
	}
	return CVSSScore{Vector: vector, Score: score, Severity: cvssSeverity(score)}, nil
}

func cvssRoundUp(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

func cvssSeverity(s float64) string {
	switch {
	case s == 0:
		return "info"
	case s < 4:
		return "low"
	case s < 7:
		return "medium"
	case s < 9:
		return "high"
	}
	return "critical"
}
