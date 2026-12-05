package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDotEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	content := "# comment\n\nRADAR_TEST_A=one\nexport RADAR_TEST_B = \"two words\"\nRADAR_TEST_C='x=y'\nRADAR_TEST_KEEP=from-file\nnot a setting\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RADAR_TEST_KEEP", "from-env")
	for _, k := range []string{"RADAR_TEST_A", "RADAR_TEST_B", "RADAR_TEST_C"} {
		t.Setenv(k, "") // registers cleanup
		os.Unsetenv(k)
	}

	n, err := LoadDotEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"RADAR_TEST_A": "one", "RADAR_TEST_B": "two words", "RADAR_TEST_C": "x=y", "RADAR_TEST_KEEP": "from-env"}
	for k, v := range want {
		if got := os.Getenv(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if n != 3 {
		t.Errorf("loaded %d values, want 3 (real environment variables win)", n)
	}
}

func TestLoadDotEnvMissingFileIsFine(t *testing.T) {
	n, err := LoadDotEnv(filepath.Join(t.TempDir(), ".env"))
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
