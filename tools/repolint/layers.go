package main

import (
	"fmt"
	"path"
	"strings"
)

const modulePrefix = "reasonix/"

// Transport-agnostic control.Controller sits behind every frontend; nothing
// below it may reach up. See REASONIX.md.
var frontends = []string{
	"internal/frontend/acp",
	"internal/assembly/boot",
	"internal/frontend/cli",
	"internal/frontend/clisession",
	"internal/frontend/schedulerun",
	"internal/frontend/serve",
	"internal/frontend/tui",
}

// Utility layer: these packages carry no knowledge of the kernel and must
// stay importable from anywhere without dragging a dependency graph along.
// One may reach another: the layer is closed, so that drags nothing in, and
// refusing it is what leaves the same judgement copied into several of them.
var leaves = []string{
	"internal/base/workspacefile",
	"internal/contract/delivery",
	"internal/contract/ablation",
	"internal/contract/agentgraph",
	"internal/contract/agentpreset",
	"internal/contract/chartspec",
	"internal/contract/surfacespec",
	"internal/contract/walletformat",
	"internal/model/billing",
	"internal/platform/browser",
	"internal/base/diff",
	"internal/ext/extension/rpcwire",
	"internal/state/execgraph",
	"internal/state/execjournal",
	"internal/ext/extensioncontract",
	"internal/base/filelock",
	"internal/base/fileref",
	"internal/base/fileutil",
	"internal/base/fileutil/encoding",
	"internal/base/flexstr",
	"internal/base/frontmatter",
	"internal/base/i18n",
	"internal/contract/mcpdiag",
	"internal/base/neterr",
	"internal/base/nilutil",
	"internal/platform/openwith",
	"internal/platform/packagegrant",
	"internal/contract/planmode",
	"internal/contract/process",
	"internal/base/proc",
	"internal/safety/egress",
	"internal/safety/redirectguard",
	"internal/platform/releaseasset",
	"internal/platform/terminal",
	"internal/platform/wsl",
	"internal/base/retrieval",
	"internal/base/rulelist",
	"internal/base/scratch",
	"internal/base/shellparse",
	"internal/state/store",
	"internal/state/peermail",
	"internal/state/trustedstate",
	"internal/contract/surface",
	"internal/base/sysproxy",
	"internal/base/textutil",
	"internal/base/tokencount",
	"internal/state/usagereport",
	"internal/model/visionimage",
	"internal/base/workspaceid",
	"internal/state/workspacelease",
	"internal/state/workspacelist",
}

func checkLayering(imports map[string][]importRef) []Finding {
	var out []Finding
	for _, rel := range sortedKeys(imports) {
		pkg := path.Dir(rel)
		for _, ref := range imports[rel] {
			dep, ok := strings.CutPrefix(ref.path, modulePrefix)
			if !ok {
				continue
			}
			if msg := violates(pkg, dep); msg != "" {
				out = append(out, Finding{rel, ref.line, ruleLayering, msg, 1})
			}
		}
	}
	return out
}

func violates(pkg, dep string) string {
	switch {
	case matches(leaves, pkg) && !matches(leaves, dep):
		return fmt.Sprintf("%s is a utility-layer package and must not import %s", pkg, dep)
	case under(dep, "internal/session/control") && !matches(frontends, pkg) && !under(pkg, "internal/session/control") && !host(pkg):
		return fmt.Sprintf("%s may not import %s: the controller is reachable from frontends and entrypoints only", pkg, dep)
	case matches(frontends, dep) && !above(pkg):
		return fmt.Sprintf("%s may not import the %s frontend: move shared behavior below the controller", pkg, dep)
	}
	return ""
}

// A host assembles the whole system to run it. benchmarks/* are hosts in that
// sense — each is a main that builds a real agent — and a harness reproducing
// the shipped surface has to reach the frontend that defines it. This opens
// nothing to the kernel: the rule that matters is that nothing below a
// frontend may import one, and benchmarks are above every frontend.
func host(pkg string) bool {
	return under(pkg, "cmd") || under(pkg, "desktop") || under(pkg, "benchmarks")
}

// above reports whether a package sits at or over the frontend line, which is
// the only place a frontend may be imported from.
func above(pkg string) bool {
	return matches(frontends, pkg) || host(pkg)
}

func under(pkg, root string) bool { return pkg == root || strings.HasPrefix(pkg, root+"/") }

func matches(roots []string, pkg string) bool {
	for _, root := range roots {
		if under(pkg, root) {
			return true
		}
	}
	return false
}
