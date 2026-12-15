package serve

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path"
	"testing"
)

func uploadedName(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var view struct {
		Wallpaper *struct {
			URL string `json:"url"`
		} `json:"wallpaper"`
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil || view.Wallpaper == nil {
		t.Fatalf("upload answered %s: %v", rec.Body.String(), err)
	}
	return path.Base(view.Wallpaper.URL)
}

type failingReader struct{ after int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("connection reset")
	}
	n := min(len(p), f.after)
	for i := range p[:n] {
		p[i] = 1
	}
	f.after -= n
	return n, nil
}

func TestCSRFGuardAdmitsBinaryWallpaperOnlyAtItsRoute(t *testing.T) {
	reached := false
	guarded := csrfGuard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	for target, want := range map[string]bool{"/appearance/wallpaper?mime=image/png": true, "/appearance/zoom": false, "/runtimes/x/close": false} {
		reached = false
		req := httptest.NewRequest(http.MethodPost, target, nil)
		req.Header.Set("Content-Type", "application/octet-stream")
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if reached != want {
			t.Errorf("%s: reached = %v, want %v (status %d)", target, reached, want, rec.Code)
		}
	}
}
