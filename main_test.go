package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadRuleConfigsDirectory(t *testing.T) {
	configs, err := loadRuleConfigs("rules")
	if err != nil {
		t.Fatalf("loadRuleConfigs(rules): %v", err)
	}
	if len(configs) != 13 {
		t.Fatalf("got %d configs, want 13", len(configs))
	}
	for i, cfg := range configs {
		if !strings.Contains(cfg, "rules:") || !strings.Contains(cfg, "- id:") {
			t.Errorf("config %d missing rules/id", i)
		}
	}
}

func TestLoadRuleConfigsMarkdown(t *testing.T) {
	configs, err := loadRuleConfigs("vuln_pattern.md")
	if err != nil {
		t.Fatalf("loadRuleConfigs(vuln_pattern.md): %v", err)
	}
	if len(configs) != 12 {
		t.Fatalf("got %d configs, want 12", len(configs))
	}
}

func TestLoadRuleConfigsYAMLAndErrors(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "one.yaml")
	if err := os.WriteFile(yamlPath, []byte("rules:\n  - id: test-rule\n    languages: [go]\n    message: m\n    severity: INFO\n    pattern: foo()\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	configs, err := loadRuleConfigs(yamlPath)
	if err != nil {
		t.Fatalf("loadRuleConfigs(yaml): %v", err)
	}
	if len(configs) != 1 || !strings.Contains(configs[0], "test-rule") {
		t.Fatalf("unexpected configs: %#v", configs)
	}

	emptyDir := filepath.Join(dir, "empty")
	if err := os.Mkdir(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuleConfigs(emptyDir); err == nil {
		t.Fatal("expected error for empty rules directory")
	}

	mdPath := filepath.Join(dir, "no-blocks.md")
	if err := os.WriteFile(mdPath, []byte("# no yaml here\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuleConfigs(mdPath); err == nil {
		t.Fatal("expected error for markdown without yaml blocks")
	}
}
