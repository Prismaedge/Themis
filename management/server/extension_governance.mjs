import { ensureBrowserSensorPackage } from './browser_sensor_package.mjs'
import { channelPolicies } from './channel_policies.mjs'

export async function extensionGovernance(store) {
  const metadata = await ensureBrowserSensorPackage()
  const observations = (store.events || []).filter((event) => event.decision?.browser_evidence)
  const endpoints = new Map()
  const versions = new Map()
  for (const event of observations) {
    const evidence = event.decision.browser_evidence
    const current = endpoints.get(event.endpoint_id) || { endpoint_id: event.endpoint_id, endpoint_user: event.endpoint_user || event.endpoint_id, observations: 0, extension_versions: [], last_observation: '', reason_code: '' }
    current.observations += 1
    if (!current.extension_versions.includes(evidence.extension_version)) current.extension_versions.push(evidence.extension_version)
    if (!current.last_observation || event.occurred_at > current.last_observation) {
      current.last_observation = event.occurred_at
      current.reason_code = evidence.reason_code
      current.extension_versions = [evidence.extension_version]
    }
    endpoints.set(event.endpoint_id, current)
    const version = evidence.extension_version || 'unknown'
    versions.set(version, (versions.get(version) || 0) + 1)
  }
  return {
    package: {
      id: metadata.id, version: metadata.version, sha256: metadata.sha256,
      minimum_agent_version: process.env.THEMIS_BROWSER_SENSOR_MIN_AGENT_VERSION || '0.1.18',
      crx_url: '/browser-sensor/themis-browser-sensor.crx', manifest_url: '/browser-sensor/manifest.xml', public_key_url: '/browser-sensor/public-key',
      install_modes: ['manual_unpacked', 'managed_crx'],
    },
    summary: {
      endpoints_observed: endpoints.size,
      observations: observations.length,
      versions: [...versions.entries()].map(([version, count]) => ({ version, count })),
    },
    endpoints: [...endpoints.values()].sort((left, right) => right.last_observation.localeCompare(left.last_observation)),
    rules: channelPolicies(store).filter((policy) => policy.channel === 'browser_extension'),
  }
}
