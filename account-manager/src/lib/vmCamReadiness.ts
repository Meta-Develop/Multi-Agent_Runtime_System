/** Host account observations do not prove a connected VM execution broker. */
export function vmExecutionRequirement(providerId: string): string {
  switch (providerId) {
    case 'claude-code':
      return 'VM execution not ready: host broker integration required.'
    case 'codex-cli':
    case 'gemini-cli':
    case 'grok-cli':
    case 'cursor':
    case 'github-copilot':
      return 'VM execution not ready: a separately authenticated, CAM-managed guest account is required.'
    default:
      return 'VM execution is unsupported for this provider.'
  }
}
