//go:build !integration

package workflow

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/github/gh-aw/pkg/constants"
	"github.com/github/gh-aw/pkg/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func claudeAzureAuth() *EngineAuthConfig {
	return &EngineAuthConfig{Type: "github-oidc", Provider: "azure", AzureTenantID: "tenant", AzureClientID: "client"}
}

func TestClaudeAzureOIDCAuthentication(t *testing.T) {
	gateway := map[string]string{"ANTHROPIC_BASE_URL": "https://gateway.example.com"}
	for _, tt := range []struct {
		name     string
		auth     *EngineAuthConfig
		env      map[string]string
		provider LLMProvider
		firewall bool
		keyless  bool
	}{
		{name: "Entra behind AWF with gateway", auth: claudeAzureAuth(), env: gateway, firewall: true, keyless: true},
		{name: "Entra behind AWF without gateway", auth: claudeAzureAuth(), firewall: true},
		{name: "Entra without AWF", auth: claudeAzureAuth(), env: gateway},
		{name: "API key", env: gateway, firewall: true},
		{name: "incomplete Entra auth", auth: &EngineAuthConfig{Type: "github-oidc", Provider: "azure"}, env: gateway, firewall: true},
		{name: "GitHub inference", auth: claudeAzureAuth(), env: gateway, provider: LLMProviderGitHub, firewall: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := &WorkflowData{
				EngineConfig:       &EngineConfig{ID: "claude", LLMProvider: tt.provider, Auth: tt.auth, Env: tt.env},
				NetworkPermissions: &NetworkPermissions{Firewall: &FirewallConfig{Enabled: tt.firewall}},
			}
			engine := NewClaudeEngine()
			secrets := engine.GetRequiredSecretNames(data)
			if tt.keyless {
				assert.NotContains(t, secrets, "ANTHROPIC_API_KEY")
				assert.Empty(t, engine.GetSecretValidationStep(data))
			} else if tt.provider != LLMProviderGitHub {
				assert.Contains(t, secrets, "ANTHROPIC_API_KEY")
				assert.NotEmpty(t, engine.GetSecretValidationStep(data))
			}
		})
	}
	assert.False(t, isAnthropicAzureOIDC(nil))
	assert.False(t, isAnthropicAzureOIDC(&WorkflowData{}))
}

func TestClaudeAzureOIDCWorkflow(t *testing.T) {
	dir := testutil.TempDir(t, "claude-azure-oidc-*")
	workflows := filepath.Join(dir, constants.GetWorkflowDir())
	require.NoError(t, os.MkdirAll(workflows, 0o755))
	file := filepath.Join(workflows, "entra.md")
	require.NoError(t, os.WriteFile(file, []byte(`---
on: workflow_dispatch
permissions:
  contents: read
  id-token: write
engine:
  id: claude
  auth:
    type: github-oidc
    provider: azure
    azure-tenant-id: 00000000-0000-0000-0000-000000000001
    azure-client-id: 00000000-0000-0000-0000-000000000002
    azure-scope: api://00000000-0000-0000-0000-000000000003/.default
  env:
    ANTHROPIC_BASE_URL: https://gateway.example.com
network:
  allowed: [defaults, gateway.example.com, login.microsoftonline.com]
safe-outputs:
  add-comment:
---
Inspect the repository and report findings.
`), 0o644))
	require.NoError(t, NewCompiler().CompileWorkflow(file))
	content, err := os.ReadFile(filepath.Join(workflows, "entra.lock.yml"))
	require.NoError(t, err)
	lock := string(content)
	assert.NotContains(t, lock, "Validate ANTHROPIC_API_KEY secret")
	assert.Contains(t, lock, "AWF_AUTH_TYPE: github-oidc")
	assert.Contains(t, lock, "AWF_AUTH_PROVIDER: azure")
	assert.Contains(t, lock, "AWF_AUTH_AZURE_SCOPE: api://00000000-0000-0000-0000-000000000003/.default")
	assert.Contains(t, lock, `\"anthropic\":{\"host\":\"gateway.example.com\"}`)
	assert.Contains(t, lock, "--exclude-env ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	assert.Contains(t, lock, "--exclude-env ACTIONS_ID_TOKEN_REQUEST_URL")
	detectionSection := extractJobSection(lock, "detection")
	assert.NotEmpty(t, detectionSection)
	assert.NotContains(t, detectionSection, "Validate ANTHROPIC_API_KEY secret")
}

func TestClaudeAzureOIDCFallbackKeepsKeylessProvider(t *testing.T) {
	data := &WorkflowData{
		Model: "claude-sonnet-4-6",
		EngineConfig: &EngineConfig{
			ID: "claude", FallbackModels: []string{"anthropic/claude-haiku-4-5"},
			Auth: claudeAzureAuth(),
			Env:  map[string]string{"ANTHROPIC_BASE_URL": "https://gateway.example.com"},
		},
		NetworkPermissions: &NetworkPermissions{Firewall: &FirewallConfig{Enabled: true}},
	}
	assert.Empty(t, fallbackProviderSecretNames(data))
	assert.Empty(t, buildFallbackProviderValidationSteps(data))

	data.EngineConfig.FallbackModels = append(data.EngineConfig.FallbackModels, "openai/gpt-5.4")
	assert.Equal(t, []string{"CODEX_API_KEY", "OPENAI_API_KEY"}, fallbackProviderSecretNames(data))
}

func TestValidateClaudeAzureOIDCRequiresGateway(t *testing.T) {
	data := &WorkflowData{EngineConfig: &EngineConfig{ID: "claude", Auth: claudeAzureAuth()}}
	err := validateAzureWIFEngineAuth(data)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "engine.env.ANTHROPIC_BASE_URL")

	data.EngineConfig.Env = map[string]string{"ANTHROPIC_BASE_URL": "https://gateway.example.com"}
	require.NoError(t, validateAzureWIFEngineAuth(data))

	codex := &WorkflowData{EngineConfig: &EngineConfig{ID: "codex", Auth: claudeAzureAuth()}}
	require.NoError(t, validateAzureWIFEngineAuth(codex))
}
