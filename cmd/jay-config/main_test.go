package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

const longSecret = "abcdefghijklmnopqrstuvwxyz0123456" // 33 chars

func validYAML() string {
	return `data_dir: ./data
listen_addr: ":4010"
admin_addr: ":4011"
native_addr: ":4012"
admin_token: ` + longSecret + `
signing_secret: ` + longSecret + `
log_level: info
rate_limit: 100
rate_burst: 200
trust_proxy_headers: true
scrub:
  interval_hours: 6
  bytes_per_sec: 52428800
  max_per_run: 100
seed_token:
  account: acct_123
  id: tok_123
  secret: s3cret
`
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestYAMLToEnv_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	out := filepath.Join(dir, ".env")
	writeFile(t, in, validYAML())

	code, _, stderrOut := runCLI(t, "yaml-to-env", "--input", in, "--output", out)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderrOut)
	}

	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	content := string(data)

	wants := map[string]string{
		"JAY_DATA_DIR":             "./data",
		"JAY_LISTEN_ADDR":          ":4010",
		"JAY_ADMIN_TOKEN":          longSecret,
		"JAY_LOG_LEVEL":            "info",
		"JAY_RATE_LIMIT":           "100",
		"JAY_RATE_BURST":           "200",
		"JAY_TRUST_PROXY_HEADERS":  "true",
		"JAY_SCRUB_INTERVAL_HOURS": "6",
		"JAY_SCRUB_BYTES_PER_SEC":  "52428800",
		"JAY_SCRUB_MAX_PER_RUN":    "100",
		"JAY_SEED_TOKEN_ACCOUNT":   "acct_123",
		"JAY_SEED_TOKEN_ID":        "tok_123",
		"JAY_SEED_TOKEN_SECRET":    "s3cret",
	}
	for k, v := range wants {
		needle := k + "=" + v
		if !strings.Contains(content, needle) {
			t.Errorf("expected %q in output, got:\n%s", needle, content)
		}
	}
}

func TestYAMLToEnv_PreservesInterpolation(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	out := filepath.Join(dir, ".env")
	writeFile(t, in, `admin_token: ${MY_ADMIN_TOKEN}
signing_secret: ${MY_SIGNING_SECRET}
`)

	code, _, stderrOut := runCLI(t, "yaml-to-env", "--input", in, "--output", out)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderrOut)
	}
	data, _ := os.ReadFile(out)
	content := string(data)
	if !strings.Contains(content, "JAY_ADMIN_TOKEN=${MY_ADMIN_TOKEN}") {
		t.Errorf("interpolation not preserved: %s", content)
	}
	if !strings.Contains(content, "JAY_SIGNING_SECRET=${MY_SIGNING_SECRET}") {
		t.Errorf("interpolation not preserved: %s", content)
	}
}

func TestYAMLToEnv_NestedNamespaces(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	out := filepath.Join(dir, ".env")
	writeFile(t, in, `scrub:
  interval_hours: 12
seed_token:
  account: a
  id: i
  secret: s
`)
	code, _, _ := runCLI(t, "yaml-to-env", "--input", in, "--output", out)
	if code != 0 {
		t.Fatal("non-zero exit")
	}
	data, _ := os.ReadFile(out)
	content := string(data)
	wants := []string{
		"JAY_SCRUB_INTERVAL_HOURS=12",
		"JAY_SEED_TOKEN_ACCOUNT=a",
		"JAY_SEED_TOKEN_ID=i",
		"JAY_SEED_TOKEN_SECRET=s",
	}
	for _, w := range wants {
		if !strings.Contains(content, w) {
			t.Errorf("missing %q in %s", w, content)
		}
	}
}

func TestYAMLToEnv_UnknownKey(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	out := filepath.Join(dir, ".env")
	writeFile(t, in, `data_dir: ./data
mystery_key: 42
scrub:
  interval_hours: 6
  bogus_nested: yes
`)
	code, _, stderrOut := runCLI(t, "yaml-to-env", "--input", in, "--output", out)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderrOut)
	}
	if !strings.Contains(stderrOut, "mystery_key") {
		t.Errorf("expected warning about mystery_key, got: %s", stderrOut)
	}
	if !strings.Contains(stderrOut, "scrub.bogus_nested") {
		t.Errorf("expected warning about scrub.bogus_nested, got: %s", stderrOut)
	}
	data, _ := os.ReadFile(out)
	if !strings.Contains(string(data), "JAY_DATA_DIR=./data") {
		t.Errorf("expected JAY_DATA_DIR to be written")
	}
}

func TestEnvToYAML_RoundTrip(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, ".env")
	out := filepath.Join(dir, "config.yml")
	writeFile(t, in, `# comment
JAY_DATA_DIR=./data
JAY_LISTEN_ADDR=:4010
JAY_ADMIN_TOKEN=`+longSecret+`
JAY_SIGNING_SECRET=`+longSecret+`
JAY_LOG_LEVEL=info
JAY_RATE_LIMIT=100
JAY_RATE_BURST=200
JAY_TRUST_PROXY_HEADERS=true
JAY_SCRUB_INTERVAL_HOURS=6
JAY_SCRUB_BYTES_PER_SEC=52428800
JAY_SCRUB_MAX_PER_RUN=100
JAY_SEED_TOKEN_ACCOUNT=acct
JAY_SEED_TOKEN_ID=id
JAY_SEED_TOKEN_SECRET=secret
`)

	code, _, stderrOut := runCLI(t, "env-to-yaml", "--input", in, "--output", out)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderrOut)
	}
	data, _ := os.ReadFile(out)
	content := string(data)
	for _, w := range []string{
		"data_dir: ./data",
		"scrub:",
		"  interval_hours: 6",
		"seed_token:",
		"  account: acct",
	} {
		if !strings.Contains(content, w) {
			t.Errorf("missing %q in output:\n%s", w, content)
		}
	}
}

func TestEnvToYAML_TypeInference(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, ".env")
	out := filepath.Join(dir, "config.yml")
	writeFile(t, in, `JAY_DATA_DIR=./data
JAY_RATE_LIMIT=250.5
JAY_RATE_BURST=200
JAY_TRUST_PROXY_HEADERS=true
`)
	code, _, _ := runCLI(t, "env-to-yaml", "--input", in, "--output", out)
	if code != 0 {
		t.Fatal("non-zero exit")
	}
	data, _ := os.ReadFile(out)
	content := string(data)

	if !strings.Contains(content, "rate_burst: 200") {
		t.Errorf("rate_burst should render as int: %s", content)
	}
	if !strings.Contains(content, "trust_proxy_headers: true") {
		t.Errorf("trust_proxy_headers should render as bool: %s", content)
	}
	if !strings.Contains(content, "rate_limit: 250.5") {
		t.Errorf("rate_limit should render as float: %s", content)
	}
	if !strings.Contains(content, "data_dir: ./data") {
		t.Errorf("data_dir should render as string: %s", content)
	}
}

func TestEnvToYAML_NestedNamespaces(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, ".env")
	out := filepath.Join(dir, "config.yml")
	writeFile(t, in, `JAY_SCRUB_INTERVAL_HOURS=6
JAY_SCRUB_MAX_PER_RUN=50
JAY_SEED_TOKEN_ACCOUNT=a
JAY_SEED_TOKEN_ID=i
JAY_SEED_TOKEN_SECRET=s
`)
	code, _, _ := runCLI(t, "env-to-yaml", "--input", in, "--output", out)
	if code != 0 {
		t.Fatal("non-zero exit")
	}
	data, _ := os.ReadFile(out)
	content := string(data)
	for _, w := range []string{"scrub:", "  interval_hours: 6", "  max_per_run: 50", "seed_token:", "  account: a", "  id: i", "  secret: s"} {
		if !strings.Contains(content, w) {
			t.Errorf("missing %q in:\n%s", w, content)
		}
	}
}

func TestValidate_Valid(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	writeFile(t, in, validYAML())

	code, stdoutOut, stderrOut := runCLI(t, "validate", "--input", in)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d, stderr=%s", code, stderrOut)
	}
	if !strings.Contains(stdoutOut, "OK:") {
		t.Errorf("expected OK in stdout, got: %s", stdoutOut)
	}
}

func TestValidate_MissingSecret(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	writeFile(t, in, `data_dir: ./data
signing_secret: `+longSecret+`
`)
	code, _, stderrOut := runCLI(t, "validate", "--input", in)
	if code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(stderrOut, "admin_token") {
		t.Errorf("expected error mentioning admin_token: %s", stderrOut)
	}
}

func TestValidate_ShortSecret(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	writeFile(t, in, `admin_token: short
signing_secret: `+longSecret+`
`)
	code, _, stderrOut := runCLI(t, "validate", "--input", in)
	if code == 0 {
		t.Fatalf("expected non-zero exit, stderr=%s", stderrOut)
	}
	if !strings.Contains(stderrOut, "32 characters") {
		t.Errorf("expected length error: %s", stderrOut)
	}
}

func TestValidate_InterpolatedSecret(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	writeFile(t, in, `admin_token: ${ADMIN_TOKEN}
signing_secret: ${SIGNING_SECRET}
`)
	code, _, stderrOut := runCLI(t, "validate", "--input", in)
	if code != 0 {
		t.Fatalf("expected exit 0 for interpolated secrets, got %d, stderr=%s", code, stderrOut)
	}
}

func TestValidate_PartialSeedToken(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	writeFile(t, in, `admin_token: `+longSecret+`
signing_secret: `+longSecret+`
seed_token:
  account: a
  id: i
`)
	code, _, stderrOut := runCLI(t, "validate", "--input", in)
	if code == 0 {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(stderrOut, "seed_token") || !strings.Contains(stderrOut, "secret") {
		t.Errorf("expected seed_token partial error mentioning missing 'secret': %s", stderrOut)
	}
}

func TestValidate_UnknownKey(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	writeFile(t, in, `admin_token: `+longSecret+`
signing_secret: `+longSecret+`
mystery_top_level: hello
`)
	code, stdoutOut, stderrOut := runCLI(t, "validate", "--input", in)
	if code != 0 {
		t.Fatalf("expected exit 0 (warning only), got %d, stderr=%s", code, stderrOut)
	}
	if !strings.Contains(stderrOut, "mystery_top_level") {
		t.Errorf("expected warning for unknown key: stderr=%s", stderrOut)
	}
	if !strings.Contains(stdoutOut, "OK:") {
		t.Errorf("expected OK stdout, got: %s", stdoutOut)
	}
}

func TestCLI_NoArgs(t *testing.T) {
	code, _, stderrOut := runCLI(t)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	if !strings.Contains(stderrOut, "Usage") {
		t.Errorf("expected usage in stderr: %s", stderrOut)
	}
}

func TestCLI_UnknownSubcommand(t *testing.T) {
	code, _, stderrOut := runCLI(t, "bogus")
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	if !strings.Contains(stderrOut, "unknown subcommand") {
		t.Errorf("expected unknown subcommand message: %s", stderrOut)
	}
}

func TestYAMLToEnv_ToStdout(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "config.yml")
	writeFile(t, in, `data_dir: ./data
`)
	code, stdoutOut, _ := runCLI(t, "yaml-to-env", "--input", in)
	if code != 0 {
		t.Fatal("non-zero exit")
	}
	if !strings.Contains(stdoutOut, "JAY_DATA_DIR=./data") {
		t.Errorf("expected stdout to contain JAY_DATA_DIR, got: %s", stdoutOut)
	}
}

func TestEnvToYAML_Interpolated(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, ".env")
	out := filepath.Join(dir, "config.yml")
	writeFile(t, in, `JAY_ADMIN_TOKEN=${ADMIN_TOKEN}
JAY_SCRUB_INTERVAL_HOURS=${INTERVAL}
`)
	code, _, _ := runCLI(t, "env-to-yaml", "--input", in, "--output", out)
	if code != 0 {
		t.Fatal("non-zero exit")
	}
	data, _ := os.ReadFile(out)
	content := string(data)
	if !strings.Contains(content, "${ADMIN_TOKEN}") {
		t.Errorf("interpolation not preserved in yaml: %s", content)
	}
	if !strings.Contains(content, "${INTERVAL}") {
		t.Errorf("interpolation on int field not preserved: %s", content)
	}
}

func TestEnvToYAML_OmitsEmptyVarsExceptNativeAddr(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, ".env")
	out := filepath.Join(dir, "config.yml")
	writeFile(t, in, `JAY_DATA_DIR=./data
JAY_ADMIN_TOKEN=
JAY_TLS_CERT=""
JAY_TLS_KEY=''
JAY_TRUST_PROXY_HEADERS=
JAY_SCRUB_INTERVAL_HOURS=
JAY_RATE_LIMIT=
JAY_NATIVE_ADDR=
`)
	code, _, stderrOut := runCLI(t, "env-to-yaml", "--input", in, "--output", out)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderrOut)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, "data_dir: ./data") {
		t.Errorf("missing data_dir: %s", content)
	}
	if !strings.Contains(content, `native_addr: ""`) {
		t.Errorf("empty JAY_NATIVE_ADDR must be preserved as native_addr: \"\":\n%s", content)
	}
	for _, omitted := range []string{"admin_token", "tls_cert", "tls_key", "trust_proxy_headers", "scrub", "rate_limit"} {
		if strings.Contains(content, omitted) {
			t.Errorf("empty env var %s should be omitted, got:\n%s", omitted, content)
		}
	}
}

func TestEnvToYAML_StrictBooleanParsing(t *testing.T) {
	for _, bad := range []string{"yes", "no", "on", "off", "maybe", "2"} {
		t.Run("invalid_"+bad, func(t *testing.T) {
			dir := t.TempDir()
			in := filepath.Join(dir, ".env")
			out := filepath.Join(dir, "config.yml")
			writeFile(t, in, "JAY_TRUST_PROXY_HEADERS="+bad+"\n")
			code, _, stderrOut := runCLI(t, "env-to-yaml", "--input", in, "--output", out)
			if code == 0 {
				t.Fatalf("invalid bool %q succeeded, expected error", bad)
			}
			if !strings.Contains(stderrOut, "not a bool") {
				t.Errorf("expected bool error on stderr, got: %s", stderrOut)
			}
		})
	}

	for _, tc := range []struct{ raw, want string }{
		{"true", "trust_proxy_headers: true"},
		{"1", "trust_proxy_headers: true"},
		{"TRUE", "trust_proxy_headers: true"},
		{"false", "trust_proxy_headers: false"},
		{"0", "trust_proxy_headers: false"},
		{"FALSE", "trust_proxy_headers: false"},
	} {
		t.Run("valid_"+tc.raw, func(t *testing.T) {
			dir := t.TempDir()
			in := filepath.Join(dir, ".env")
			out := filepath.Join(dir, "config.yml")
			writeFile(t, in, "JAY_TRUST_PROXY_HEADERS="+tc.raw+"\n")
			code, _, stderrOut := runCLI(t, "env-to-yaml", "--input", in, "--output", out)
			if code != 0 {
				t.Fatalf("valid bool %q failed: %s", tc.raw, stderrOut)
			}
			data, _ := os.ReadFile(out)
			if !strings.Contains(string(data), tc.want) {
				t.Errorf("got:\n%s\nwant %q", string(data), tc.want)
			}
		})
	}
}

func TestEnvToYAML_OutputPermissions0600(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, ".env")
	out := filepath.Join(dir, "config.yml")
	writeFile(t, in, "JAY_ADMIN_TOKEN="+longSecret+"\n")

	code, _, stderrOut := runCLI(t, "env-to-yaml", "--input", in, "--output", out)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderrOut)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatalf("stat output: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("output permissions = %04o, want 0600", perm)
	}

	// Overwriting a pre-existing 0644 file must also tighten permissions to 0600.
	if err := os.Chmod(out, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	code, _, stderrOut = runCLI(t, "env-to-yaml", "--input", in, "--output", out)
	if code != 0 {
		t.Fatalf("overwrite exit=%d stderr=%s", code, stderrOut)
	}
	info, err = os.Stat(out)
	if err != nil {
		t.Fatalf("stat overwritten output: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("overwritten permissions = %04o, want 0600", perm)
	}
}

// A quoted scalar reaches the server as a string, and the loader parses it
// with strconv (toBool, toInt64, toFloat64 in cmd/jay), so "true", "5" and
// "0.5" boot the server, as does a whole float such as 50.0 for an integer
// key. The validator used to reject all four.
func TestValidate_ScalarsTheServerAccepts(t *testing.T) {
	for _, line := range []string{
		`trust_proxy_headers: "true"`,
		`trust_proxy_headers: "1"`,
		`rate_burst: "50"`,
		`rate_burst: 50.0`,
		`rate_limit: "0.5"`,
		`rate_limit: "3"`,
	} {
		t.Run(line, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "config.yml")
			writeFile(t, in, validYAML()+line+"\n")
			if code, _, stderrOut := runCLI(t, "validate", "--input", in); code != 0 {
				t.Fatalf("%q boots the server but was rejected: %s", line, stderrOut)
			}
		})
	}

	for _, tc := range []struct{ line, want string }{
		{`trust_proxy_headers: "yes"`, "expected bool for trust_proxy_headers"},
		{`rate_burst: "fifty"`, "expected int for rate_burst"},
		{`rate_burst: 50.5`, "expected int for rate_burst"},
		{`rate_limit: "fast"`, "expected float for rate_limit"},
	} {
		t.Run(tc.line, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "config.yml")
			writeFile(t, in, validYAML()+tc.line+"\n")
			code, _, stderrOut := runCLI(t, "validate", "--input", in)
			if code == 0 {
				t.Fatalf("%q validated; the server refuses it", tc.line)
			}
			if !strings.Contains(stderrOut, tc.want) {
				t.Errorf("stderr does not name the problem %q: %s", tc.want, stderrOut)
			}
		})
	}
}

func TestValidate_RateLimits(t *testing.T) {
	base := "admin_token: " + longSecret + "\nsigning_secret: " + longSecret + "\n"

	badCases := []struct {
		name, extra, wantErr string
	}{
		{"negative rate_limit", "rate_limit: -1\n", "rate_limit must be >= 0"},
		{"yaml nan", "rate_limit: .nan\n", "rate_limit must be finite"},
		{"string NaN", "rate_limit: \"NaN\"\n", "rate_limit must be finite"},
		{"yaml +inf", "rate_limit: .inf\n", "rate_limit must be finite"},
		{"yaml -inf", "rate_limit: -.inf\n", "rate_limit must be finite"},
		{"string +Inf", "rate_limit: \"+Inf\"\n", "rate_limit must be finite"},
		{"string -Inf", "rate_limit: \"-Inf\"\n", "rate_limit must be finite"},
		{"negative rate_burst with zero rate_limit", "rate_limit: 0\nrate_burst: -1\n", "rate_burst must be >= 0"},
		{"zero rate_burst with default positive rate_limit", "rate_burst: 0\n", "rate_burst must be > 0"},
		{"zero rate_burst with explicit positive rate_limit", "rate_limit: 0.5\nrate_burst: 0\n", "rate_burst must be > 0"},
		{"zero float rate_burst with positive rate_limit", "rate_limit: 10\nrate_burst: 0.0\n", "rate_burst must be > 0"},
		{"overflow rate_burst", "rate_burst: 2147483648\n", "rate_burst must be <="},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "config.yml")
			writeFile(t, in, base+tc.extra)
			code, _, stderrOut := runCLI(t, "validate", "--input", in)
			if code == 0 {
				t.Fatalf("expected non-zero exit for:\n%s", tc.extra)
			}
			if !strings.Contains(stderrOut, tc.wantErr) {
				t.Errorf("want error %q, got: %s", tc.wantErr, stderrOut)
			}
		})
	}

	okCases := []struct{ name, extra string }{
		{"zero rate_limit and zero rate_burst", "rate_limit: 0\nrate_burst: 0\n"},
		{"positive rate_limit and positive rate_burst", "rate_limit: 10.5\nrate_burst: 1\n"},
	}
	for _, tc := range okCases {
		t.Run(tc.name, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "config.yml")
			writeFile(t, in, base+tc.extra)
			if code, _, stderrOut := runCLI(t, "validate", "--input", in); code != 0 {
				t.Fatalf("expected exit 0 for %q, stderr: %s", tc.extra, stderrOut)
			}
		})
	}
}

func TestValidate_TLSPairs(t *testing.T) {
	base := "admin_token: " + longSecret + "\nsigning_secret: " + longSecret + "\n"

	badCases := []struct {
		name, extra, wantErr string
	}{
		{"tls_cert without tls_key", "tls_cert: /etc/jay/cert.pem\n", "tls_cert is set without tls_key"},
		{"tls_key without tls_cert", "tls_key: /etc/jay/key.pem\n", "tls_key is set without tls_cert"},
		{"tls_cert with empty tls_key", "tls_cert: /etc/jay/cert.pem\ntls_key: \"\"\n", "tls_cert is set without tls_key"},
		{"native_tls_cert without native_tls_key", "native_tls_cert: /etc/jay/nc.pem\n", "native_tls_cert is set without native_tls_key"},
		{"native_tls_key without native_tls_cert", "native_tls_key: /etc/jay/nk.pem\n", "native_tls_key is set without native_tls_cert"},
		{"native_tls_key with null native_tls_cert", "native_tls_cert:\nnative_tls_key: /etc/jay/nk.pem\n", "native_tls_key is set without native_tls_cert"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "config.yml")
			writeFile(t, in, base+tc.extra)
			code, _, stderrOut := runCLI(t, "validate", "--input", in)
			if code == 0 {
				t.Fatalf("expected non-zero exit for:\n%s", tc.extra)
			}
			if !strings.Contains(stderrOut, tc.wantErr) {
				t.Errorf("want error %q, got: %s", tc.wantErr, stderrOut)
			}
		})
	}

	okCases := []struct{ name, extra string }{
		{"both tls set", "tls_cert: /c.pem\ntls_key: /k.pem\n"},
		{"both native tls set", "native_tls_cert: /nc.pem\nnative_tls_key: /nk.pem\n"},
		{"both empty", "tls_cert: \"\"\ntls_key: \"\"\nnative_tls_cert:\nnative_tls_key:\n"},
		{"interpolated templates", "tls_cert: ${JAY_TLS_CERT:-}\ntls_key: ${JAY_TLS_KEY:-}\n"},
	}
	for _, tc := range okCases {
		t.Run(tc.name, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "config.yml")
			writeFile(t, in, base+tc.extra)
			if code, _, stderrOut := runCLI(t, "validate", "--input", in); code != 0 {
				t.Fatalf("expected exit 0 for %q, stderr: %s", tc.extra, stderrOut)
			}
		})
	}
}

func TestValidate_SeedTokenRules(t *testing.T) {
	base := "admin_token: " + longSecret + "\nsigning_secret: " + longSecret + "\n"

	badCases := []struct {
		name, block, wantErr string
	}{
		{"empty mapping", "seed_token: {}\n", "seed_token is partial"},
		{"empty account", "seed_token:\n  account: \"\"\n  id: i\n  secret: s\n", "empty required field"},
		{"empty id", "seed_token:\n  account: a\n  id: \"\"\n  secret: s\n", "empty required field"},
		{"empty secret", "seed_token:\n  account: a\n  id: i\n  secret: \"\"\n", "empty required field"},
		{"null secret", "seed_token:\n  account: a\n  id: i\n  secret:\n", "empty required field"},
		{"all three empty", "seed_token:\n  account: \"\"\n  id: \"\"\n  secret: \"\"\n", "empty required field"},
		{"secret > 72 bytes", "seed_token:\n  account: a\n  id: i\n  secret: " + strings.Repeat("x", 73) + "\n", "72-byte limit"},
		{"non-string secret", "seed_token:\n  account: a\n  id: i\n  secret: 12345\n", "expected string for seed_token.secret"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "config.yml")
			writeFile(t, in, base+tc.block)
			code, _, stderrOut := runCLI(t, "validate", "--input", in)
			if code == 0 {
				t.Fatalf("expected non-zero exit for:\n%s", tc.block)
			}
			if !strings.Contains(stderrOut, tc.wantErr) {
				t.Errorf("want error %q, got: %s", tc.wantErr, stderrOut)
			}
		})
	}

	t.Run("secret exactly 72 bytes is valid", func(t *testing.T) {
		in := filepath.Join(t.TempDir(), "config.yml")
		writeFile(t, in, base+"seed_token:\n  account: a\n  id: i\n  secret: "+strings.Repeat("x", 72)+"\n")
		if code, _, stderrOut := runCLI(t, "validate", "--input", in); code != 0 {
			t.Fatalf("expected 72-byte secret to pass, stderr: %s", stderrOut)
		}
	})
}
