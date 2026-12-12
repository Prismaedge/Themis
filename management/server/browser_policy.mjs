export function canonicalBrowserPolicyForSignature(policy) {
  const canonical = {
    id: policy.id,
    enabled: policy.enabled,
    action: policy.action,
  }
  // Legacy metadata is signed for compatibility, but inspection failure handling
  // is controlled exclusively by the separately signed browser_sensor manifest.
  if (typeof policy.browser_continue === 'boolean') canonical.browser_continue = policy.browser_continue
  if (typeof policy.browser_fail_closed === 'boolean') canonical.browser_fail_closed = policy.browser_fail_closed
  return canonical
}
