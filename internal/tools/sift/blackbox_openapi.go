package sift

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type openapiParam struct {
	Name string `yaml:"name"`
	In   string `yaml:"in"`
}

type openapiOperation struct {
	Parameters  []openapiParam `yaml:"parameters"`
	RequestBody struct {
		Content map[string]any `yaml:"content"`
	} `yaml:"requestBody"`
}

type openapiPathItem struct {
	Parameters []openapiParam    `yaml:"parameters"`
	Get        *openapiOperation `yaml:"get"`
	Put        *openapiOperation `yaml:"put"`
	Post       *openapiOperation `yaml:"post"`
	Delete     *openapiOperation `yaml:"delete"`
	Options    *openapiOperation `yaml:"options"`
	Head       *openapiOperation `yaml:"head"`
	Patch      *openapiOperation `yaml:"patch"`
	Trace      *openapiOperation `yaml:"trace"`
}

type openapiDoc struct {
	OpenAPI string `yaml:"openapi"`
	Swagger string `yaml:"swagger"`
	Info    struct {
		Title   string `yaml:"title"`
		Version string `yaml:"version"`
	} `yaml:"info"`
	Servers []struct {
		URL string `yaml:"url"`
	} `yaml:"servers"`
	Host     string                     `yaml:"host"`
	BasePath string                     `yaml:"basePath"`
	Paths    map[string]openapiPathItem `yaml:"paths"`
}

func (item openapiPathItem) operations() map[string]*openapiOperation {
	out := map[string]*openapiOperation{}
	for method, op := range map[string]*openapiOperation{
		"GET": item.Get, "POST": item.Post, "PUT": item.Put, "PATCH": item.Patch,
		"DELETE": item.Delete, "OPTIONS": item.Options, "HEAD": item.Head, "TRACE": item.Trace,
	} {
		if op != nil {
			out[method] = op
		}
	}
	return out
}

func loadOpenAPISpec(root, rel string) (openapiDoc, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return openapiDoc{}, fmt.Errorf("blackbox_web: path is required for action=openapi")
	}
	abs, ok := resolveConfinedPath(root, rel)
	if !ok {
		return openapiDoc{}, fmt.Errorf("blackbox_web: %q: %w", rel, ErrPathOutsideWorkspace)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return openapiDoc{}, fmt.Errorf("blackbox_web: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > httpRequestFileMax {
		return openapiDoc{}, fmt.Errorf("blackbox_web: openapi spec must be a regular file under 2MiB")
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return openapiDoc{}, fmt.Errorf("blackbox_web: %w", err)
	}
	var doc openapiDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return openapiDoc{}, fmt.Errorf("blackbox_web: parsing openapi spec: %w", err)
	}
	if len(doc.Paths) == 0 || (doc.OpenAPI == "" && doc.Swagger == "") {
		return openapiDoc{}, fmt.Errorf("blackbox_web: file is not an OpenAPI or Swagger document with paths")
	}
	return doc, nil
}

func openAPIBase(doc openapiDoc, override string) string {
	if base := strings.TrimSpace(override); base != "" {
		return base
	}
	if len(doc.Servers) > 0 {
		if base := strings.TrimSpace(doc.Servers[0].URL); base != "" {
			return base
		}
	}
	if doc.Host != "" {
		return "https://" + strings.TrimSpace(doc.Host) + strings.TrimSpace(doc.BasePath)
	}
	return ""
}

func openAPIPathOps(item openapiPathItem) ([]string, []string) {
	ops := item.operations()
	paramsSet := map[string]bool{}
	var params []string
	add := func(p openapiParam) {
		name := strings.TrimSpace(p.Name)
		if name == "" || paramsSet[name] {
			return
		}
		paramsSet[name] = true
		params = append(params, name)
	}
	for _, p := range item.Parameters {
		add(p)
	}
	var methods []string
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE"} {
		op := ops[method]
		if op == nil {
			continue
		}
		methods = append(methods, method)
		for _, p := range op.Parameters {
			add(p)
		}
	}
	sort.Strings(params)
	return methods, params
}

func recordOpenAPIEndpoint(st *blackboxState, path string, methods, params []string) bool {
	ep := st.Endpoints[path]
	if ep == nil {
		if len(st.Endpoints) >= blackboxMaxEndpoints {
			return false
		}
		ep = &blackboxEndpoint{Source: "openapi"}
		st.Endpoints[path] = ep
	}
	if ep.Source == "" {
		ep.Source = "openapi"
	}
	for _, method := range methods {
		if !containsString(ep.Methods, method) {
			ep.Methods = append(ep.Methods, method)
		}
	}
	for _, name := range params {
		if !containsString(ep.Params, name) {
			ep.Params = append(ep.Params, name)
		}
	}
	sort.Strings(ep.Methods)
	sort.Strings(ep.Params)
	return true
}

func (t *blackboxWebTool) execOpenAPI(a blackboxArgs) (string, error) {
	doc, err := loadOpenAPISpec(t.root, a.Path)
	if err != nil {
		return "", err
	}
	st := t.loadState()
	base := openAPIBase(doc, a.URL)
	recorded, skipped := 0, 0
	type row struct {
		path, methods string
		params        []string
	}
	var rows []row
	for path, item := range doc.Paths {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		methods, params := openAPIPathOps(item)
		if !recordOpenAPIEndpoint(st, path, methods, params) {
			skipped++
			continue
		}
		recorded++
		rows = append(rows, row{path: path, methods: strings.Join(methods, ","), params: params})
	}
	if err := t.saveState(st); err != nil {
		return "", fmt.Errorf("blackbox_web: %w", err)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].path < rows[j].path })
	var b strings.Builder
	fmt.Fprintf(&b, "openapi: title=%q version=%q paths=%d recorded=%d skipped_cap=%d base=%s\n",
		doc.Info.Title, doc.Info.Version, len(doc.Paths), recorded, skipped, base)
	for i, r := range rows {
		if i >= 80 {
			fmt.Fprintf(&b, "- ... %d more endpoints\n", len(rows)-80)
			break
		}
		fmt.Fprintf(&b, "- %s methods=[%s] params=%v\n", r.path, r.methods, r.params)
	}
	b.WriteString("hint: use path_matrix/auth_matrix/inject_matrix/redirect_matrix/idor_matrix against these endpoints\n")
	fmt.Fprintf(&b, "coverage: %s", t.coverageLine(st))
	return b.String(), nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
