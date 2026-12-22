package workstation

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestMain drops inherited Git settings before any test runs. GIT_DIR or
// GIT_INDEX_FILE would send the Git fixtures' commits to a real repository.
func TestMain(m *testing.M) {
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "GIT_") {
			_ = os.Unsetenv(name)
		}
	}
	_ = os.Setenv("GIT_ALLOW_PROTOCOL", "file")
	_ = os.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	_ = os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	os.Exit(m.Run())
}

func TestInheritedGitSettingsAreDropped(t *testing.T) {
	if os.Getenv("FIXTURE_CHILD") == "1" {
		if dir, set := os.LookupEnv("GIT_DIR"); set {
			t.Fatalf("GIT_DIR=%s survived TestMain", dir)
		}
		if config := os.Getenv("GIT_CONFIG_GLOBAL"); config != os.DevNull {
			t.Fatalf("GIT_CONFIG_GLOBAL=%s survived TestMain", config)
		}
		return
	}
	child := exec.Command(os.Args[0], "-test.run=^TestInheritedGitSettingsAreDropped$")
	child.Env = append(os.Environ(), "FIXTURE_CHILD=1", "GIT_DIR="+t.TempDir(), "GIT_CONFIG_GLOBAL="+t.TempDir())
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
