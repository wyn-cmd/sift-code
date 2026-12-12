package serve

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// codeLaunchTokenRequired refuses a state-changing request that carries no
// launch token.
const codeLaunchTokenRequired = "auth.launch_token_required"

// provenOperator reports a request some boundary already authenticated: the
// in-process transport or a paired device.
func provenOperator(r *http.Request) bool {
	if fromInProcess(r) {
		return true
	}
	id, ok := DeviceOf(r.Context())
	return ok && id != ""
}

// presentsLaunchToken reports whether r carries this launch's token as an
// Authorization bearer.
func (ag *authGate) presentsLaunchToken(r *http.Request) bool {
	if ag.token == "" {
		return false
	}
	scheme, value, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	return ok && strings.EqualFold(scheme, "Bearer") && launchTokenEqual(value, ag.token)
}

func launchTokenEqual(got, want string) bool {
	got = strings.TrimSpace(got)
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// mutationGate holds every mutation to the launch token.
// Approvals require the launch token even then: reaching the listener does not
// make a caller the operator, and any mutation can widen what the agent may do,
// so the method decides rather than a list of routes.
func (ag *authGate) mutationGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !safeMethod(r.Method) && !provenOperator(r) && !ag.presentsLaunchToken(r) {
			refuse(w, http.StatusForbidden, codeLaunchTokenRequired, "approvals require the launch token", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}
