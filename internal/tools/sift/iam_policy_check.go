package sift

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type iamPolicyCheckTool struct{ root string }

func newIAMPolicyCheckTool(root string) *iamPolicyCheckTool { return &iamPolicyCheckTool{root: root} }

const iamMaxFiles = 200

func (t *iamPolicyCheckTool) Name() string { return "iam_policy_check" }
func (t *iamPolicyCheckTool) Description() string {
	return "Read AWS IAM policy documents (.json) in the workspace and flag over-broad grants: full administrator access, service-wide wildcards on every resource, NotAction or NotResource with Allow, iam:PassRole on every resource, known privilege-escalation actions, and public principals without a Condition in resource or trust policies. Accepts a bare policy, a {PolicyDocument} or {AssumeRolePolicyDocument} wrapper, or a list of them. Local and offline: it reads files only and never calls a cloud API."
}
func (t *iamPolicyCheckTool) ReadOnly() bool { return true }
func (t *iamPolicyCheckTool) Schema() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "required": ["path"],
  "properties": {
    "path": { "type": "string", "description": "Workspace-relative policy file or folder of .json policies." },
    "max_findings": { "type": "integer", "description": "Findings to list (default 50, max 300)." }
  }
}`)
}

type iamStatement struct {
	Effect      string          `json:"Effect"`
	Action      json.RawMessage `json:"Action"`
	NotAction   json.RawMessage `json:"NotAction"`
	Resource    json.RawMessage `json:"Resource"`
	NotResource json.RawMessage `json:"NotResource"`
	Principal   json.RawMessage `json:"Principal"`
	Condition   json.RawMessage `json:"Condition"`
	Sid         string          `json:"Sid"`
}

type iamFinding struct {
	severity, where, rule, why string
}

// iamEscalation are actions that let a principal raise its own or another's permissions.
var iamEscalation = map[string]string{
	"iam:createpolicyversion":     "can write a new default policy version for any policy it can reach",
	"iam:setdefaultpolicyversion": "can switch a policy to an older, broader version",
	"iam:attachuserpolicy":        "can attach any managed policy to a user",
	"iam:attachrolepolicy":        "can attach any managed policy to a role",
	"iam:attachgrouppolicy":       "can attach any managed policy to a group",
	"iam:putuserpolicy":           "can write an inline policy on a user",
	"iam:putrolepolicy":           "can write an inline policy on a role",
	"iam:putgrouppolicy":          "can write an inline policy on a group",
	"iam:createaccesskey":         "can mint credentials for another user",
	"iam:createloginprofile":      "can set a console password for another user",
	"iam:updateloginprofile":      "can reset another user's console password",
	"iam:updateassumerolepolicy":  "can rewrite who may assume a role",
	"iam:addusertogroup":          "can join any group it can name",
	"lambda:updatefunctioncode":   "can change code that runs under a function's role",
	"cloudformation:createstack":  "can deploy resources under a passed service role",
	"sts:assumerole":              "can assume any role whose trust policy allows it",
}

func (t *iamPolicyCheckTool) Execute(ctx context.Context, raw json.RawMessage) (string, error) {
	var args struct {
		Path        string `json:"path"`
		MaxFindings int    `json:"max_findings"`
	}
	if err := json.Unmarshal(raw, &args); err != nil {
		return "", fmt.Errorf("iam_policy_check: invalid args: %w", err)
	}
	host := scannerHost{root: t.root}
	rel, err := host.confine(args.Path, "")
	if err != nil || strings.TrimSpace(args.Path) == "" {
		return "", fmt.Errorf("iam_policy_check: path: %w", orMissing(err))
	}
	files, err := iamFiles(filepath.Join(t.root, rel))
	if err != nil {
		return "", fmt.Errorf("iam_policy_check: %w", err)
	}
	var all []iamFinding
	var notPolicy []string
	policies := 0
	for _, f := range files {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		name, _ := filepath.Rel(t.root, f)
		name = filepath.ToSlash(name)
		body, err := os.ReadFile(f)
		if err != nil {
			notPolicy = append(notPolicy, name+": unreadable")
			continue
		}
		docs := iamDocuments(body)
		if len(docs) == 0 {
			notPolicy = append(notPolicy, name)
			continue
		}
		for i, d := range docs {
			policies++
			where := name
			if len(docs) > 1 {
				where = fmt.Sprintf("%s[%d]", name, i)
			}
			all = append(all, checkIAMDocument(where, d)...)
		}
	}
	return capRender(renderIAM(all, policies, notPolicy, clampCount(args.MaxFindings, 50, 300))), nil
}

func iamFiles(start string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(p), ".json") && len(out) < iamMaxFiles {
			out = append(out, p)
		}
		return nil
	})
	if err == nil && len(out) == 0 {
		err = fmt.Errorf("no .json files under the path")
	}
	return out, err
}

type iamDocument struct {
	Statement []iamStatement
	trust     bool
}

// iamDocuments finds every policy document in a JSON file: a bare policy, a wrapper
// holding PolicyDocument or AssumeRolePolicyDocument, or a list of either.
func iamDocuments(body []byte) []iamDocument {
	var any1 any
	if json.Unmarshal(body, &any1) != nil {
		return nil
	}
	var out []iamDocument
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e, depth+1)
			}
		case map[string]any:
			if _, ok := x["Statement"]; ok {
				if d, ok := decodeIAM(x); ok {
					out = append(out, d)
				}
				return
			}
			for _, k := range []string{"PolicyDocument", "AssumeRolePolicyDocument", "Policy", "policy"} {
				if sub, ok := x[k]; ok && depth < 4 {
					walk(sub, depth+1)
					if k == "AssumeRolePolicyDocument" && len(out) > 0 {
						out[len(out)-1].trust = true
					}
				}
			}
		}
	}
	walk(any1, 0)
	return out
}

func decodeIAM(m map[string]any) (iamDocument, bool) {
	b, _ := json.Marshal(m["Statement"])
	var stmts []iamStatement
	if err := json.Unmarshal(b, &stmts); err != nil {
		var one iamStatement
		if json.Unmarshal(b, &one) != nil {
			return iamDocument{}, false
		}
		stmts = []iamStatement{one}
	}
	return iamDocument{Statement: stmts}, true
}

// iamStrings reads a JSON string or list of strings.
func iamStrings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	_ = json.Unmarshal(raw, &many)
	return many
}

func iamHasCondition(raw json.RawMessage) bool {
	var m map[string]any
	return json.Unmarshal(raw, &m) == nil && len(m) > 0
}

// iamPublicPrincipal reports a principal that names everyone: "*", or {"AWS": "*"}.
func iamPublicPrincipal(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	for _, s := range iamStrings(raw) {
		if s == "*" {
			return true
		}
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	for _, v := range m {
		for _, s := range iamStrings(v) {
			if s == "*" {
				return true
			}
		}
	}
	return false
}

func checkIAMDocument(where string, d iamDocument) []iamFinding {
	var out []iamFinding
	for i, st := range d.Statement {
		if !strings.EqualFold(st.Effect, "Allow") {
			continue
		}
		at := fmt.Sprintf("%s statement %d", where, i)
		if st.Sid != "" {
			at += " (" + st.Sid + ")"
		}
		actions, resources := iamStrings(st.Action), iamStrings(st.Resource)
		allRes := false
		for _, r := range resources {
			allRes = allRes || r == "*"
		}
		add := func(sev, rule, why string) { out = append(out, iamFinding{sev, at, rule, why}) }
		hasCond := iamHasCondition(st.Condition)
		for _, a := range actions {
			la := strings.ToLower(a)
			switch {
			case a == "*" && allRes:
				add("CRITICAL", "admin-access", "allows every action on every resource")
			case a == "*":
				add("HIGH", "all-actions", "allows every action on the listed resources")
			case la == "iam:*" && allRes:
				add("CRITICAL", "iam-wildcard", "allows every IAM action on every resource, which is administrator access in practice")
			case strings.HasSuffix(la, ":*") && allRes:
				add("HIGH", "service-wildcard", a+" on every resource")
			case la == "iam:passrole" && allRes:
				add("HIGH", "passrole-any", "can pass any role to a service, so it can run code with that role's permissions")
			}
			if why, ok := iamEscalation[la]; ok && allRes && la != "sts:assumerole" {
				add("HIGH", "privilege-escalation", a+": "+why)
			}
			if la == "sts:assumerole" && allRes && !hasCond {
				add("MEDIUM", "assume-any-role", why2(iamEscalation[la]))
			}
		}
		if len(st.NotAction) > 0 {
			add("HIGH", "not-action-allow", "Allow with NotAction grants everything except the listed actions, including ones added later")
		}
		if len(st.NotResource) > 0 {
			add("MEDIUM", "not-resource-allow", "Allow with NotResource covers every resource except the listed ones")
		}
		if iamPublicPrincipal(st.Principal) && !hasCond {
			rule, why := "public-principal", "a Principal of * with no Condition lets anyone use this statement"
			if d.trust {
				rule, why = "public-trust", "the trust policy lets any principal assume the role"
			}
			add("CRITICAL", rule, why)
		}
	}
	return out
}

func why2(s string) string { return "sts:AssumeRole on every resource: " + s }

func renderIAM(fs []iamFinding, policies int, notPolicy []string, max int) string {
	sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].severity) > severityRank(fs[j].severity) })
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.severity]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "iam_policy_check: %d findings in %d policy documents (CRITICAL=%d HIGH=%d MEDIUM=%d)\n", len(fs), policies, counts["CRITICAL"], counts["HIGH"], counts["MEDIUM"])
	for i, f := range fs {
		if i == max {
			fmt.Fprintf(&b, "... %d more findings not listed (raise max_findings or narrow path)\n", len(fs)-max)
			break
		}
		fmt.Fprintf(&b, "- [%s] %s %s: %s\n", f.severity, f.rule, f.where, f.why)
	}
	if len(notPolicy) > 0 {
		shown := notPolicy[:min(len(notPolicy), 5)]
		fmt.Fprintf(&b, "%d .json files held no policy document: %s\n", len(notPolicy), strings.Join(shown, ", "))
	}
	return b.String()
}
