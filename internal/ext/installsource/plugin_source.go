package installsource

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"reasonix/internal/platform/gitcmd"
)

func (t *Tool) preparePluginSource(ctx context.Context, source, mode string) (string, string, func(), error) {
	source = strings.TrimSpace(source)
	if after, ok := strings.CutPrefix(source, "git:github.com/"); ok {
		source = "https://github.com/" + after
	}
	if isURL(source) {
		src, ok := parseGitHubRepoSource(source)
		if !ok {
			return "", "", func() {}, newErr(ErrUnsupportedKind, "plugin URL %q is not a GitHub repository", source)
		}
		tmp, err := os.MkdirTemp("", "reasonix-plugin-*")
		if err != nil {
			return "", "", func() {}, err
		}
		// Without git the same tree still arrives as a tarball, so a machine with
		// no git installed can still install a plugin.
		if !gitcmd.Available() {
			commit, err := t.fetchGitHubTarball(ctx, src, tmp)
			if err != nil {
				_ = os.RemoveAll(tmp)
				return "", "", func() {}, err
			}
			if commit == "" && fullGitSHA.MatchString(src.Branch) {
				commit = strings.ToLower(src.Branch)
			}
			root, err := pluginRootFromClone(tmp, src.Path)
			if err != nil {
				_ = os.RemoveAll(tmp)
				return "", "", func() {}, err
			}
			return root, commit, func() { _ = os.RemoveAll(tmp) }, nil
		}
		cloneURL := fmt.Sprintf("https://github.com/%s/%s.git", src.Owner, src.Repo)
		// --branch takes a ref name, never an object id, so a commit-pinned
		// source clones the default branch and then fetches its own commit.
		pinned := fullGitSHA.MatchString(src.Branch)
		args := []string{"clone", "--depth=1"}
		if src.Branch != "" && !pinned {
			args = append(args, "--branch", src.Branch)
		}
		args = append(args, cloneURL, tmp)
		cmd := pluginGitCommand(ctx, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			_ = os.RemoveAll(tmp)
			return "", "", func() {}, newErr(ErrSourceUnreadable, "git clone failed: %v: %s", err, strings.TrimSpace(string(out)))
		}
		if pinned {
			if err := checkoutPluginCommit(ctx, tmp, src.Branch); err != nil {
				_ = os.RemoveAll(tmp)
				return "", "", func() {}, newErr(ErrSourceUnreadable, "%v", err)
			}
		}
		commit := ""
		rev := pluginGitCommand(ctx, "-C", tmp, "rev-parse", "HEAD")
		if out, err := rev.Output(); err == nil {
			commit = strings.TrimSpace(string(out))
		}
		root, err := pluginRootFromClone(tmp, src.Path)
		if err != nil {
			_ = os.RemoveAll(tmp)
			return "", "", func() {}, err
		}
		return root, commit, func() { _ = os.RemoveAll(tmp) }, nil
	}
	path := t.resolvePath(source)
	if looksLikeZip(path) {
		return t.preparePluginZip(path, mode)
	}
	return path, "", func() {}, nil
}

func pluginRootFromClone(cloneRoot, repoPath string) (string, error) {
	cloneRoot = filepath.Clean(cloneRoot)
	if repoPath == "" {
		return cloneRoot, nil
	}
	if strings.Contains(repoPath, "\\") {
		return "", newErr(ErrUnsupportedKind, "plugin repository path %q is not a safe relative path", repoPath)
	}
	rel := filepath.FromSlash(repoPath)
	if !filepath.IsLocal(rel) {
		return "", newErr(ErrUnsupportedKind, "plugin repository path %q escapes the cloned repository", repoPath)
	}
	root := filepath.Join(cloneRoot, rel)
	resolvedClone, err := filepath.EvalSymlinks(cloneRoot)
	if err != nil {
		return "", newErr(ErrSourceUnreadable, "cannot resolve cloned plugin repository: %v", err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", newErr(ErrSourceUnreadable, "plugin repository path %q is not readable: %v", repoPath, err)
	}
	within, err := filepath.Rel(resolvedClone, resolvedRoot)
	if err != nil || !filepath.IsLocal(within) {
		return "", newErr(ErrUnsupportedKind, "plugin repository path %q escapes the cloned repository", repoPath)
	}
	return resolvedRoot, nil
}
