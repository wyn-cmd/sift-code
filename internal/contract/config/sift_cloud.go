package config

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

// CloudConfig bounds prowler_scan: the AWS accounts it may audit without asking, its
// container, the region audited by default, & which environment variables hold the AWS
// credentials. User or global only; only the variable names are ever stored here.
type CloudConfig struct {
	Scope           []string `toml:"scope"`
	Runtime         string   `toml:"runtime"`
	Image           string   `toml:"image"`
	Memory          string   `toml:"memory"`
	CPUs            string   `toml:"cpus"`
	Region          string   `toml:"region"`
	AccessKeyEnv    string   `toml:"access_key_env"`
	SecretKeyEnv    string   `toml:"secret_key_env"`
	SessionTokenEnv string   `toml:"session_token_env"`
}

// MemoryOr is the container memory limit, 4g by default.
func (c CloudConfig) MemoryOr() string { return orSetting(c.Memory, "4g") }

// CPUsOr is the container CPU limit, 2 by default.
func (c CloudConfig) CPUsOr() string { return orSetting(c.CPUs, "2") }

// RegionOr is the region audited when a call names none, us-east-1 by default.
func (c CloudConfig) RegionOr() string { return orSetting(c.Region, "us-east-1") }

// CredentialEnvs names the access key, secret key & session token variables. They carry
// a SIFT_ prefix so an ambient AWS_* identity with wider rights is never picked up by accident.
func (c CloudConfig) CredentialEnvs() (key, secret, token string) {
	return orSetting(c.AccessKeyEnv, "SIFT_AWS_ACCESS_KEY_ID"), orSetting(c.SecretKeyEnv, "SIFT_AWS_SECRET_ACCESS_KEY"), orSetting(c.SessionTokenEnv, "SIFT_AWS_SESSION_TOKEN")
}

func orSetting(v, def string) string {
	if v = strings.TrimSpace(v); v != "" {
		return v
	}
	return def
}

func renderCloud(b *strings.Builder, c CloudConfig) {
	if reflect.DeepEqual(c, CloudConfig{}) {
		return
	}
	b.WriteString("[sift.cloud]   # AWS accounts prowler_scan may audit without asking, its container & credential variable names, user/global only\n")
	writeStringList(b, "scope", c.Scope)
	for _, kv := range [][2]string{{"runtime", c.Runtime}, {"image", c.Image}, {"memory", c.Memory}, {"cpus", c.CPUs}, {"region", c.Region},
		{"access_key_env", c.AccessKeyEnv}, {"secret_key_env", c.SecretKeyEnv}, {"session_token_env", c.SessionTokenEnv}} {
		if kv[1] != "" {
			fmt.Fprintf(b, "%s = %s\n", kv[0], strconv.Quote(kv[1]))
		}
	}
	b.WriteString("\n")
}
