const prefix = 'themis.navigation.v1.'
const maximumRecords = 256
const maximumAuthorizationLifetime = 30000
let navigationStateQueue = Promise.resolve()
const destinationKey = (tabID) => `${prefix}destination.${tabID}`
const attemptKey = (attemptID) => `${prefix}attempt.${attemptID}`

async function authorizationKey(tabID, url) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${tabID}\n${url}`))
  const hex = [...new Uint8Array(digest)].map((value) => value.toString(16).padStart(2, '0')).join('')
  return `${prefix}authorization.${hex}`
}

function fresh(record, now) {
  return record && Number.isFinite(record.expires) && record.expires > now
}

export function createNavigationState(browser = chrome, now = () => Date.now()) {
  function schedule(operation) {
    const result = navigationStateQueue.then(operation, operation)
    navigationStateQueue = result.catch(() => undefined)
    return result
  }
  async function getRecord(key) {
    const values = await browser.storage.session.get(key)
    const record = values[key]
    if (record && !fresh(record, now())) {
      await browser.storage.session.remove(key)
      return undefined
    }
    return record
  }
  function putRecord(key, record) {
    return schedule(() => browser.storage.session.set({ [key]: record }))
  }
  function takeRecord(key, expectedURL = '') {
    return schedule(async () => {
      const record = await getRecord(key)
      await browser.storage.session.remove(key)
      if (!record || expectedURL && record.url !== expectedURL) return undefined
      return record
    })
  }
  return {
    putDestination(tabID, url, expires) {
      return putRecord(destinationKey(tabID), { url, expires })
    },
    destination(tabID) {
      return schedule(() => getRecord(destinationKey(tabID)))
    },
    takeDestination(tabID) {
      return takeRecord(destinationKey(tabID))
    },
    putAttempt(attemptID, record) {
      return putRecord(attemptKey(attemptID), { ...record })
    },
    attempt(attemptID) {
      return schedule(() => getRecord(attemptKey(attemptID)))
    },
    async authorize(tabID, url, attemptID, expires) {
      const key = await authorizationKey(tabID, url)
      const boundedExpires = Math.min(expires, now() + maximumAuthorizationLifetime)
      return putRecord(key, { url, attemptID, expires: boundedExpires })
    },
    async takeAuthorization(tabID, url) {
      const key = await authorizationKey(tabID, url)
      return takeRecord(key, url)
    },
    prune() {
      return schedule(async () => {
        const values = await browser.storage.session.get(null)
        const entries = Object.entries(values).filter(([key]) => key.startsWith(prefix))
        const expired = entries.filter(([, record]) => !fresh(record, now())).map(([key]) => key)
        if (expired.length) await browser.storage.session.remove(expired)
        for (const kind of ['destination', 'attempt', 'authorization', 'exception']) {
          const active = entries.filter(([key, record]) => key.startsWith(`${prefix}${kind}.`) && fresh(record, now()))
            .sort((left, right) => left[1].expires - right[1].expires)
          const excess = active.slice(0, Math.max(0, active.length - maximumRecords)).map(([key]) => key)
          if (excess.length) await browser.storage.session.remove(excess)
        }
      })
    },
    clear() {
      return schedule(async () => {
        const values = await browser.storage.session.get(null)
        const keys = Object.keys(values).filter((key) => key.startsWith(prefix))
        if (keys.length) await browser.storage.session.remove(keys)
      })
    },
  }
}
