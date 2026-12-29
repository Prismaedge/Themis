const defaultSubmitSelectors = ['button[aria-label*="Send" i]', 'button[type="submit"]']

export const applicationCatalog = [
  { id: 'gemini', name: 'Gemini', hosts: ['gemini.google.com'], text: true, paste: true, copy: true, upload: true, response: true, submitSelectors: defaultSubmitSelectors },
  { id: 'microsoft_copilot', name: 'Microsoft Copilot', hosts: ['copilot.com', 'copilot.microsoft.com', 'copilot.cloud.microsoft'], text: true, paste: true, copy: true, upload: true, response: true, submitSelectors: defaultSubmitSelectors },
  { id: 'gmail', name: 'Gmail', hosts: ['mail.google.com'], text: true, paste: true, copy: true, upload: true, response: false, submitSelectors: ['div[role="button"][aria-label*="Send" i]', 'button[aria-label*="Send" i]', 'button[type="submit"]'] },
  { id: 'outlook', name: 'Outlook', hosts: ['outlook.office.com', 'outlook.cloud.microsoft', 'outlook.office365.com', 'outlook.live.com'], text: true, paste: true, copy: true, upload: true, response: false, submitSelectors: ['button[aria-label*="Send" i]', 'button[title*="Send" i]', 'button[type="submit"]'] },
  { id: 'facebook', name: 'Facebook', hosts: ['facebook.com', 'messenger.com'], text: true, paste: true, copy: true, upload: true, response: false, submitSelectors: ['button[type="submit"]', 'div[role="button"][aria-label*="Send" i]', 'span[dir="auto"] > div[role="button"][aria-label*="Post" i]'] },
  { id: 'onedrive', name: 'OneDrive', hosts: ['onedrive.live.com', 'sharepoint.com'], text: false, paste: false, copy: false, upload: true, response: false, submitSelectors: [] },
  { id: 'google_drive', name: 'Google Drive', hosts: ['drive.google.com'], text: false, paste: false, copy: false, upload: true, response: false, submitSelectors: [] },
]

export function applicationForProvider(provider) {
  return applicationCatalog.find((application) => application.id === provider) || null
}

export function providerForOrigin(origin) {
  const host = new URL(origin).hostname.toLowerCase()
  const application = applicationCatalog.find((candidate) => candidate.hosts.some((suffix) => host === suffix || host.endsWith(`.${suffix}`)))
  return application?.id || ''
}
