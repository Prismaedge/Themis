export type UrlCategory = { id: string; label: string; group: string; description: string }

export const urlCategoryGroups = ['Security & reputation', 'Content & regulated', 'Web applications', 'General destinations', 'Infrastructure & unclassified', 'Custom / provider-specific'] as const

export const urlCategoryCatalog: UrlCategory[] = [
  { id: 'phishing', label: 'Phishing', group: 'Security & reputation', description: 'Credential theft or impersonation destinations.' },
  { id: 'malicious', label: 'Malicious', group: 'Security & reputation', description: 'General malicious destination verdict.' },
  { id: 'malware', label: 'Malware', group: 'Security & reputation', description: 'Malware distribution or hosting.' },
  { id: 'suspicious', label: 'Suspicious', group: 'Security & reputation', description: 'Suspicious destination requiring additional scrutiny.' },
  { id: 'low_reputation', label: 'Low reputation', group: 'Security & reputation', description: 'Provider-assigned low-reputation destination.' },
  { id: 'risky', label: 'Risky', group: 'Security & reputation', description: 'General elevated-risk verdict.' },
  { id: 'command_and_control', label: 'Command and control', group: 'Security & reputation', description: 'Command-and-control infrastructure.' },
  { id: 'botnet', label: 'Botnet', group: 'Security & reputation', description: 'Botnet-related infrastructure.' },
  { id: 'cryptomining', label: 'Cryptomining', group: 'Security & reputation', description: 'Cryptocurrency mining services or browser miners.' },
  { id: 'spam', label: 'Spam', group: 'Security & reputation', description: 'Spam distribution or bulk unsolicited messaging.' },
  { id: 'compromised', label: 'Compromised', group: 'Security & reputation', description: 'Legitimate destination reported as compromised.' },
  { id: 'scam', label: 'Scam', group: 'Security & reputation', description: 'Fraudulent or scam destination.' },

  { id: 'adult_content', label: 'Adult content', group: 'Content & regulated', description: 'Adult or sexually explicit content.' },
  { id: 'gambling', label: 'Gambling', group: 'Content & regulated', description: 'Gambling, betting, casinos, and lotteries.' },
  { id: 'weapons', label: 'Weapons', group: 'Content & regulated', description: 'Weapons, explosives, and related content.' },
  { id: 'violence', label: 'Violence', group: 'Content & regulated', description: 'Violent or graphic content.' },
  { id: 'hate_speech', label: 'Hate speech', group: 'Content & regulated', description: 'Hate, discrimination, or intolerance content.' },
  { id: 'drugs', label: 'Drugs', group: 'Content & regulated', description: 'Controlled substances and drug-related content.' },
  { id: 'alcohol_tobacco', label: 'Alcohol and tobacco', group: 'Content & regulated', description: 'Alcohol, tobacco, and vaping products.' },
  { id: 'piracy', label: 'Piracy', group: 'Content & regulated', description: 'Copyright infringement and pirated content.' },
  { id: 'illegal_activity', label: 'Illegal activity', group: 'Content & regulated', description: 'Illegal products, services, or instructions.' },
  { id: 'extremism', label: 'Extremism', group: 'Content & regulated', description: 'Extremist or radicalization content.' },
  { id: 'dating', label: 'Dating', group: 'Content & regulated', description: 'Dating and matchmaking services.' },
  { id: 'online_gaming', label: 'Online gaming', group: 'Content & regulated', description: 'Games and online gaming services.' },

  { id: 'ai_tools', label: 'AI tools', group: 'Web applications', description: 'GenAI assistants and AI application platforms.' },
  { id: 'webmail', label: 'Webmail', group: 'Web applications', description: 'Browser-based email services.' },
  { id: 'social_networking', label: 'Social networking', group: 'Web applications', description: 'Social networks and community platforms.' },
  { id: 'instant_messaging', label: 'Instant messaging', group: 'Web applications', description: 'Chat and instant-messaging services.' },
  { id: 'file_sharing', label: 'File sharing', group: 'Web applications', description: 'File transfer and sharing services.' },
  { id: 'online_storage', label: 'Online storage', group: 'Web applications', description: 'Cloud drives and online storage.' },
  { id: 'streaming_media', label: 'Streaming media', group: 'Web applications', description: 'Audio and video streaming services.' },
  { id: 'remote_access', label: 'Remote access', group: 'Web applications', description: 'Remote-desktop and remote-assistance services.' },
  { id: 'search_engines', label: 'Search engines', group: 'Web applications', description: 'Web search services.' },
  { id: 'advertising', label: 'Advertising', group: 'Web applications', description: 'Advertising networks and services.' },
  { id: 'shopping', label: 'Shopping', group: 'Web applications', description: 'Online stores and marketplaces.' },
  { id: 'web_hosting', label: 'Web hosting', group: 'Web applications', description: 'Website hosting and site-building platforms.' },

  { id: 'business', label: 'Business', group: 'General destinations', description: 'Business and corporate services.' },
  { id: 'finance', label: 'Finance', group: 'General destinations', description: 'Banking, payments, investing, and financial services.' },
  { id: 'health', label: 'Health', group: 'General destinations', description: 'Health, medical, and wellness information or services.' },
  { id: 'education', label: 'Education', group: 'General destinations', description: 'Education and learning services.' },
  { id: 'news', label: 'News', group: 'General destinations', description: 'News and current-events publications.' },
  { id: 'government', label: 'Government', group: 'General destinations', description: 'Government and public-sector services.' },
  { id: 'travel', label: 'Travel', group: 'General destinations', description: 'Travel, transport, and hospitality services.' },
  { id: 'job_search', label: 'Job search', group: 'General destinations', description: 'Employment and recruitment services.' },
  { id: 'technology', label: 'Technology', group: 'General destinations', description: 'Technology information and services.' },
  { id: 'entertainment', label: 'Entertainment', group: 'General destinations', description: 'Entertainment and lifestyle content.' },
  { id: 'sports', label: 'Sports', group: 'General destinations', description: 'Sports information and services.' },
  { id: 'religion', label: 'Religion', group: 'General destinations', description: 'Religion and belief-related content.' },

  { id: 'proxy_anonymizers', label: 'Proxy and anonymizers', group: 'Infrastructure & unclassified', description: 'Proxy, VPN, and anonymization destinations.' },
  { id: 'dynamic_dns', label: 'Dynamic DNS', group: 'Infrastructure & unclassified', description: 'Dynamic DNS destinations.' },
  { id: 'url_shorteners', label: 'URL shorteners', group: 'Infrastructure & unclassified', description: 'URL-shortening and redirection services.' },
  { id: 'parked_domains', label: 'Parked domains', group: 'Infrastructure & unclassified', description: 'Parked or inactive domains.' },
  { id: 'newly_registered', label: 'Newly registered', group: 'Infrastructure & unclassified', description: 'Recently registered destination classification.' },
  { id: 'personal_sites', label: 'Personal sites', group: 'Infrastructure & unclassified', description: 'Personal websites and blogs.' },
  { id: 'content_delivery', label: 'Content delivery', group: 'Infrastructure & unclassified', description: 'Content-delivery networks and static infrastructure.' },
  { id: 'download_sites', label: 'Download sites', group: 'Infrastructure & unclassified', description: 'Software and file download destinations.' },
  { id: 'mobile_apps', label: 'Mobile apps', group: 'Infrastructure & unclassified', description: 'Mobile application stores and related services.' },
  { id: 'iot', label: 'IoT', group: 'Infrastructure & unclassified', description: 'Internet-of-things services and device portals.' },
  { id: 'unknown', label: 'Unknown', group: 'Infrastructure & unclassified', description: 'Provider has insufficient classification evidence.' },
  { id: 'uncategorized', label: 'Uncategorized', group: 'Infrastructure & unclassified', description: 'Destination has no assigned category.' },
]

export function categoriesForSelection(selected: string[]) {
  const known = new Set(urlCategoryCatalog.map((item) => item.id))
  const custom = [...new Set(selected.map((item) => item.toLowerCase()).filter((item) => item && !known.has(item)))].map((id) => ({
    id, label: id, group: 'Custom / provider-specific', description: 'Existing custom value retained for this policy. Configure equivalent provider support before enforcement.',
  }))
  return [...urlCategoryCatalog, ...custom]
}
