package workflow

func isAzureOIDCWithAWF(workflowData *WorkflowData) bool {
	if workflowData == nil || workflowData.EngineConfig == nil || workflowData.EngineConfig.Auth == nil {
		return false
	}
	auth := workflowData.EngineConfig.Auth
	return auth.Type == "github-oidc" && auth.Provider == "azure" &&
		auth.AzureTenantID != "" && auth.AzureClientID != "" && isFirewallEnabled(workflowData)
}

// AWF binds Entra tokens only to an explicitly configured upstream, so Azure
// OIDC covers Anthropic traffic only when ANTHROPIC_BASE_URL names one.
func isAnthropicAzureOIDC(workflowData *WorkflowData) bool {
	return isAzureOIDCWithAWF(workflowData) && extractAPITargetHost(workflowData, "ANTHROPIC_BASE_URL") != ""
}

func anthropicUsesOIDC(workflowData *WorkflowData) bool {
	return isAnthropicWIF(workflowData) || isDatabricksOIDC(workflowData) || isAnthropicAzureOIDC(workflowData)
}
