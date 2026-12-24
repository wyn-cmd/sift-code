package sift

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

var osintSPFAll = []string{"all", "+all", "-all", "~all", "?all"}

func (t *osintLookupTool) lookupTXT(ctx context.Context, name string) ([]string, error) {
	if t.txtLookup != nil {
		return t.txtLookup(ctx, name)
	}
	return net.DefaultResolver.LookupTXT(ctx, name)
}

func (t *osintLookupTool) lookupCAA(ctx context.Context, name string) ([]string, error) {
	if t.caaLookup != nil {
		return t.caaLookup(ctx, name)
	}
	server := ""
	if t.ep.Resolver != nil {
		if norm, err := NormalizeResolver(t.ep.Resolver()); err == nil {
			server = norm
		}
	}
	if server == "" {
		s, err := systemResolverAddr()
		if err != nil {
			return nil, err
		}
		server = s
	}
	np := &netProbeTool{}
	rep, err := np.dnsQuery(ctx, server, name, dnsTypeCAA)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ans := range rep.answers {
		if ans.Header.Type == dnsTypeCAA && ans.Body != nil {
			if body, ok := ans.Body.(*dnsmessage.UnknownResource); ok {
				out = append(out, formatCAARecord(body.Data))
			}
		}
	}
	return out, nil
}

func formatCAARecord(data []byte) string {
	if len(data) < 3 {
		return fmt.Sprintf("raw(%d bytes)", len(data))
	}
	flags := data[0]
	tagLen := int(data[1])
	if 2+tagLen > len(data) {
		return fmt.Sprintf("raw(%d bytes)", len(data))
	}
	tag := string(data[2 : 2+tagLen])
	val := string(data[2+tagLen:])
	return fmt.Sprintf("%d %s %q", flags, oneLine(tag, 32), oneLine(val, 120))
}

func (t *osintLookupTool) runEmailPosture(ctx context.Context, domain string) (string, error) {
	var b strings.Builder
	var findings []string
	fmt.Fprintf(&b, "email_posture %s:\n", domain)

	// SPF
	txts, spfErr := t.lookupTXT(ctx, domain)
	spfRecord := ""
	spfCount := 0
	if spfErr == nil {
		for _, txt := range txts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=spf1") {
				spfRecord = strings.TrimSpace(txt)
				spfCount++
			}
		}
	}
	switch {
	case spfErr != nil:
		fmt.Fprintf(&b, "  SPF: lookup error (%v)\n", spfErr)
	case spfCount == 0:
		fmt.Fprintf(&b, "  SPF: missing\n")
		findings = append(findings, "[high] Missing SPF record allows arbitrary sender spoofing")
	default:
		if spfCount > 1 {
			findings = append(findings, fmt.Sprintf("[high] Multiple SPF records (%d) cause RFC 7208 PermError", spfCount))
		}
		lookups, mechFindings, qualifier := t.countSPFLookups(ctx, domain, spfRecord, 0, map[string]bool{domain: true})
		fmt.Fprintf(&b, "  SPF: %s\n", oneLine(spfRecord, 240))
		fmt.Fprintf(&b, "  SPF DNS lookups: %d/%d, terminal: %s\n", lookups, osintSPFLookupMax, orNone(qualifier))
		if lookups > osintSPFLookupMax {
			findings = append(findings, fmt.Sprintf("[high] SPF requires %d DNS lookups (exceeds RFC 7208 limit of %d, PermError)", lookups, osintSPFLookupMax))
		}
		switch qualifier {
		case "+all":
			findings = append(findings, "[critical] SPF ends with +all (allows any host to send mail)")
		case "?all":
			findings = append(findings, "[medium] SPF ends with ?all (neutral; weak spoof protection)")
		case "":
			findings = append(findings, "[medium] SPF has no terminal all/redirect mechanism")
		}
		findings = append(findings, mechFindings...)
	}

	// DMARC
	dmarcTxts, dmarcErr := t.lookupTXT(ctx, "_dmarc."+domain)
	dmarcRec := ""
	if dmarcErr == nil {
		for _, txt := range dmarcTxts {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(txt)), "v=dmarc1") {
				dmarcRec = strings.TrimSpace(txt)
				break
			}
		}
	}
	switch {
	case dmarcErr != nil && !isNotFoundDNSError(dmarcErr):
		fmt.Fprintf(&b, "  DMARC: lookup error (%v)\n", dmarcErr)
	case dmarcRec == "":
		fmt.Fprintf(&b, "  DMARC: missing\n")
		findings = append(findings, "[high] Missing DMARC record leaves header-From spoofing unmitigated")
	default:
		tags := parseTagMap(dmarcRec)
		p := strings.ToLower(tags["p"])
		sp := strings.ToLower(tags["sp"])
		pct := tags["pct"]
		fmt.Fprintf(&b, "  DMARC: %s\n", oneLine(dmarcRec, 240))
		fmt.Fprintf(&b, "  DMARC policy: p=%s sp=%s pct=%s adkim=%s aspf=%s\n",
			orNone(p), orNone(sp), orDefault(pct, "100"), orDefault(tags["adkim"], "r"), orDefault(tags["aspf"], "r"))
		if p == "none" || p == "" {
			findings = append(findings, "[medium] DMARC policy is p=none (monitoring only; does not block spoofed mail)")
		}
		if pct != "" {
			if n, err := strconv.Atoi(pct); err == nil && n < 100 {
				findings = append(findings, fmt.Sprintf("[low] DMARC pct=%d applies policy to less than 100%% of mail", n))
			}
		}
	}

	// MTA-STS & TLS-RPT
	if sts, err := t.lookupTXT(ctx, "_mta-sts."+domain); err == nil && hasPrefixIn(sts, "v=stsv1") {
		fmt.Fprintf(&b, "  MTA-STS: present\n")
	} else {
		fmt.Fprintf(&b, "  MTA-STS: missing\n")
	}
	if rpt, err := t.lookupTXT(ctx, "_smtp._tls."+domain); err == nil && hasPrefixIn(rpt, "v=tlsrptv1") {
		fmt.Fprintf(&b, "  TLS-RPT: present\n")
	} else {
		fmt.Fprintf(&b, "  TLS-RPT: missing\n")
	}

	// CAA
	caa, caaErr := t.lookupCAA(ctx, domain)
	switch {
	case caaErr != nil:
		fmt.Fprintf(&b, "  CAA: unavailable (%v)\n", caaErr)
	case len(caa) == 0:
		fmt.Fprintf(&b, "  CAA: none\n")
		findings = append(findings, "[info] No CAA records restrict which CAs may issue certificates")
	default:
		fmt.Fprintf(&b, "  CAA: %s\n", strings.Join(caa, "; "))
	}

	if len(findings) > 0 {
		b.WriteString("\nFindings:\n")
		for _, f := range findings {
			fmt.Fprintf(&b, "- %s\n", f)
		}
	}
	return b.String(), nil
}

func (t *osintLookupTool) countSPFLookups(ctx context.Context, domain, record string, depth int, seen map[string]bool) (int, []string, string) {
	if depth > osintMaxSPFDepth {
		return 0, []string{fmt.Sprintf("[medium] SPF include depth exceeded %d at %s", osintMaxSPFDepth, domain)}, ""
	}
	total := 0
	var findings []string
	qualifier := ""
	for _, tok := range strings.Fields(record) {
		low := strings.ToLower(tok)
		switch {
		case slices.Contains(osintSPFAll, low):
			qualifier = low
		case hasAnyPrefix(low, "include:", "+include:", "~include:", "-include:", "?include:"):
			_, inc, _ := strings.Cut(low, ":")
			inc = strings.TrimSuffix(inc, ".")
			sub, subF, _, err := t.followSPF(ctx, inc, depth, seen)
			total += 1 + sub
			findings = append(findings, subF...)
			if isNotFoundDNSError(err) {
				findings = append(findings, fmt.Sprintf("[high] SPF include:%s does not resolve (potential dangling include)", inc))
			}
		case strings.HasPrefix(low, "redirect="):
			redir := strings.TrimSuffix(strings.TrimPrefix(low, "redirect="), ".")
			sub, subF, subQ, _ := t.followSPF(ctx, redir, depth, seen)
			total += 1 + sub
			findings = append(findings, subF...)
			qualifier = orDefault(subQ, "redirect="+redir)
		case low == "a" || low == "mx" || hasAnyPrefix(low, "a:", "a/", "mx:", "mx/", "exists:"):
			total++
		case low == "ptr" || strings.HasPrefix(low, "ptr:"):
			total++
			findings = append(findings, "[low] SPF uses deprecated ptr mechanism (RFC 7208)")
		}
	}
	return total, findings, qualifier
}

// followSPF counts the lookups behind an include or redirect target. A target
// already seen counts nothing, which also ends an include loop.
func (t *osintLookupTool) followSPF(ctx context.Context, name string, depth int, seen map[string]bool) (int, []string, string, error) {
	if name == "" || seen[name] {
		return 0, nil, "", nil
	}
	seen[name] = true
	txts, err := t.lookupTXT(ctx, name)
	if err != nil {
		return 0, nil, "", err
	}
	for _, txt := range txts {
		if hasPrefixIn([]string{txt}, "v=spf1") {
			total, findings, qualifier := t.countSPFLookups(ctx, name, txt, depth+1, seen)
			return total, findings, qualifier, nil
		}
	}
	return 0, nil, "", nil
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}

func parseTagMap(rec string) map[string]string {
	m := make(map[string]string)
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			m[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return m
}

func hasPrefixIn(list []string, prefix string) bool {
	p := strings.ToLower(prefix)
	for _, s := range list {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), p) {
			return true
		}
	}
	return false
}

func isNotFoundDNSError(err error) bool {
	var dnserr *net.DNSError
	return errors.As(err, &dnserr) && dnserr.IsNotFound
}

func orDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}
