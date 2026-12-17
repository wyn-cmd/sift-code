package control

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// AutomatedLimits are the caps one acknowledged automated run carries.
type AutomatedLimits struct {
	Steps  int           `json:"steps"`
	Tokens int           `json:"tokens"`
	Cost   float64       `json:"cost"`
	Wall   time.Duration `json:"wall"`
}

// AutomatedCommandAction selects what an /automated line asks for.
type AutomatedCommandAction int

const (
	AutomatedStart AutomatedCommandAction = iota + 1
	AutomatedStatus
	AutomatedStop
)

// AutomatedCommand is a parsed /automated line.
type AutomatedCommand struct {
	Action AutomatedCommandAction
	Goal   string
	Limits AutomatedLimits
}

// ParseAutomatedCommand parses /automated with leading limit flags.
func ParseAutomatedCommand(input string) (AutomatedCommand, bool) {
	trimmed := strings.TrimSpace(input)
	if trimmed != "/automated" && !strings.HasPrefix(trimmed, "/automated ") && !strings.HasPrefix(trimmed, "/automated\t") {
		return AutomatedCommand{}, false
	}
	args := strings.TrimSpace(trimmed[len("/automated"):])
	switch strings.ToLower(args) {
	case "status":
		return AutomatedCommand{Action: AutomatedStatus}, true
	case "stop", "cancel", "kill":
		return AutomatedCommand{Action: AutomatedStop}, true
	}
	limits := AutomatedLimits{Steps: DefaultAutomatedSteps, Tokens: DefaultAutomatedTokens, Cost: DefaultAutomatedCost, Wall: DefaultAutomatedWall}
	rest := args
	seen := false
	for rest != "" && strings.HasPrefix(rest, "--") {
		token, after := leadingGoalToken(rest)
		name, value, hasValue := strings.Cut(strings.TrimPrefix(token, "--"), "=")
		if !hasValue {
			next, afterNext := leadingGoalToken(strings.TrimSpace(after))
			if next == "" || strings.HasPrefix(next, "--") {
				return AutomatedCommand{}, false
			}
			value, after = next, afterNext
		}
		if !applyAutomatedLimitFlag(name, value, &limits) {
			return AutomatedCommand{}, false
		}
		seen = true
		rest = strings.TrimLeftFunc(after, unicode.IsSpace)
	}
	if rest == "" {
		if seen {
			return AutomatedCommand{}, false
		}
		return AutomatedCommand{Action: AutomatedStart, Limits: limits}, true
	}
	return AutomatedCommand{Action: AutomatedStart, Goal: rest, Limits: limits}, true
}

func applyAutomatedLimitFlag(name, value string, limits *AutomatedLimits) bool {
	intValue := func(minValue, maxValue int) (int, bool) {
		n, err := strconv.Atoi(value)
		return n, err == nil && n >= minValue && n <= maxValue
	}
	switch strings.ToLower(name) {
	case "steps":
		n, ok := intValue(1, automatedMaxSteps)
		limits.Steps = n
		return ok
	case "tokens":
		n, ok := intValue(1, automatedMaxTokens)
		limits.Tokens = n
		return ok
	case "cost":
		v, err := strconv.ParseFloat(value, 64)
		limits.Cost = v
		return err == nil && v > 0 && v <= automatedMaxCost
	case "minutes":
		n, ok := intValue(1, int(automatedMaxWall/time.Minute))
		limits.Wall = time.Duration(n) * time.Minute
		return ok
	case "seconds":
		n, ok := intValue(1, int(automatedMaxWall/time.Second))
		limits.Wall = time.Duration(n) * time.Second
		return ok
	}
	return false
}

func automatedUsage() string {
	return "usage: /automated [--steps N] [--tokens N] [--cost USD] [--minutes N | --seconds N] <goal>\n" +
		"       /automated status | stop\n" +
		fmt.Sprintf("defaults: steps=%d tokens=%d cost=%.2f wall=%s; every run needs your typed acknowledgement",
			DefaultAutomatedSteps, DefaultAutomatedTokens, DefaultAutomatedCost, DefaultAutomatedWall)
}
