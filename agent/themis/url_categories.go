// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"regexp"
	"strings"
)

var urlCategorySeparator = regexp.MustCompile(`[^a-z0-9]+`)

// Provider labels are normalized through a deliberately conservative alias
// table. Unknown labels remain lowercase and unchanged so organization-specific
// taxonomies continue to work without waiting for a Themis catalog update.
var canonicalURLCategoryAliases = map[string]string{
	"adult": "adult_content", "adults_only": "adult_content", "pornography": "adult_content", "porn": "adult_content", "sexual_content": "adult_content", "explicit_content": "adult_content", "nudity": "adult_content", "adult_content": "adult_content",
	"gambling": "gambling", "betting": "gambling", "casino": "gambling", "casinos": "gambling", "lottery": "gambling", "lotteries": "gambling", "sports_betting": "gambling",
	"phishing": "phishing", "phish": "phishing", "credential_phishing": "phishing", "credential_theft": "phishing",
	"malicious": "malicious", "malicious_site": "malicious", "dangerous": "malicious", "harmful": "malicious",
	"malware": "malware", "malware_distribution": "malware", "malicious_download": "malware", "virus": "malware",
	"suspicious": "suspicious", "suspicious_site": "suspicious", "potentially_unwanted": "suspicious",
	"low_reputation": "low_reputation", "poor_reputation": "low_reputation", "untrusted": "low_reputation",
	"risky": "risky", "high_risk": "risky", "risky_site": "risky",
	"command_and_control": "command_and_control", "c2": "command_and_control", "c2_server": "command_and_control", "command_control": "command_and_control",
	"botnet": "botnet", "botnet_c2": "botnet", "botnet_command_and_control": "botnet",
	"cryptomining": "cryptomining", "crypto_mining": "cryptomining", "cryptojacking": "cryptomining",
	"spam": "spam", "spamming": "spam", "unsolicited_email": "spam",
	"compromised": "compromised", "compromised_site": "compromised", "hacked": "compromised",
	"scam": "scam", "fraud": "scam", "fraudulent": "scam",
	"ai": "ai_tools", "gen_ai": "ai_tools", "generative_ai": "ai_tools", "artificial_intelligence": "ai_tools", "ai_tools": "ai_tools",
	"webmail": "webmail", "web_mail": "webmail", "email": "webmail",
	"social_media": "social_networking", "social_network": "social_networking", "social_networking": "social_networking",
	"chat": "instant_messaging", "messaging": "instant_messaging", "instant_messaging": "instant_messaging",
	"file_transfer": "file_sharing", "fileshare": "file_sharing", "file_sharing": "file_sharing",
	"cloud_storage": "online_storage", "cloud_drive": "online_storage", "online_storage": "online_storage",
	"streaming": "streaming_media", "audio_video": "streaming_media", "video_streaming": "streaming_media", "streaming_media": "streaming_media",
	"remote_desktop": "remote_access", "remote_assistance": "remote_access", "remote_access": "remote_access",
	"search": "search_engines", "search_engine": "search_engines", "search_engines": "search_engines",
	"ads": "advertising", "advertisements": "advertising", "advertising": "advertising",
	"games": "online_gaming", "gaming": "online_gaming", "online_gaming": "online_gaming",
	"business": "business", "business_services": "business", "corporate": "business",
	"finance": "finance", "financial": "finance", "banking": "finance", "financial_services": "finance",
	"health": "health", "healthcare": "health", "medical": "health",
	"education": "education", "educational": "education", "learning": "education",
	"news": "news", "news_media": "news",
	"government": "government", "government_services": "government", "public_sector": "government",
	"travel": "travel", "travel_and_transportation": "travel",
	"jobs": "job_search", "employment": "job_search", "careers": "job_search", "job_search": "job_search",
	"technology": "technology", "tech": "technology", "information_technology": "technology",
	"entertainment": "entertainment", "lifestyle": "entertainment",
	"sports": "sports", "sport": "sports",
	"religion": "religion", "religion_and_belief": "religion",
	"proxy": "proxy_anonymizers", "proxies": "proxy_anonymizers", "anonymizer": "proxy_anonymizers", "anonymizers": "proxy_anonymizers", "vpn": "proxy_anonymizers", "proxy_anonymizers": "proxy_anonymizers",
	"dyndns": "dynamic_dns", "dynamicdns": "dynamic_dns", "dynamic_dns": "dynamic_dns",
	"url_shortener": "url_shorteners", "shortened_url": "url_shorteners", "url_shorteners": "url_shorteners",
	"parked": "parked_domains", "parked_domain": "parked_domains", "parked_domains": "parked_domains",
	"newly_registered_domain": "newly_registered", "new_domain": "newly_registered", "newly_registered": "newly_registered",
	"personal": "personal_sites", "blog": "personal_sites", "blogs": "personal_sites", "personal_sites": "personal_sites",
	"cdn": "content_delivery", "content_delivery_network": "content_delivery", "content_delivery": "content_delivery",
	"downloads": "download_sites", "software_download": "download_sites", "download_sites": "download_sites",
	"mobile": "mobile_apps", "app_stores": "mobile_apps", "mobile_apps": "mobile_apps",
	"iot": "iot", "internet_of_things": "iot",
	"unknown": "unknown", "unknown_category": "unknown",
	"uncategorized": "uncategorized", "unclassified": "uncategorized", "no_category": "uncategorized",
	"weapons": "weapons", "weapon": "weapons", "firearms": "weapons", "explosives": "weapons",
	"violence": "violence", "violent": "violence", "graphic_violence": "violence",
	"hate": "hate_speech", "intolerance": "hate_speech", "hate_speech": "hate_speech",
	"drugs": "drugs", "narcotics": "drugs", "controlled_substances": "drugs",
	"alcohol": "alcohol_tobacco", "tobacco": "alcohol_tobacco", "vaping": "alcohol_tobacco", "alcohol_tobacco": "alcohol_tobacco",
	"piracy": "piracy", "copyright_infringement": "piracy", "torrents": "piracy",
	"illegal": "illegal_activity", "criminal_activity": "illegal_activity", "illegal_activity": "illegal_activity",
	"extremism": "extremism", "extremist": "extremism", "radicalization": "extremism",
	"dating": "dating", "dating_services": "dating", "matchmaking": "dating",
	"arjel": "gambling", "associations_religieuses": "religion", "astrology": "entertainment",
	"audio-video": "streaming_media", "bank": "finance", "bitcoin": "cryptomining",
	"celebrity": "entertainment", "cleaning": "technology", "dangerous_material": "weapons",
	"ddos": "malicious", "doh": "technology", "download": "download_sites", "drogue": "drugs",
	"educational_games": "online_gaming", "filehosting": "online_storage", "forums": "social_networking",
	"jobsearch": "job_search", "liste_bu": "education", "manga": "entertainment",
	"marketingware": "advertising", "mixed_adult": "adult_content", "mobile_phone": "mobile_apps",
	"press": "news", "publicite": "advertising", "radio": "streaming_media",
	"redirector": "proxy_anonymizers", "remote_control": "remote_access", "residential_proxies": "proxy_anonymizers",
	"sexual_education": "health", "shortener": "url_shorteners", "social_networks": "social_networking",
	"stalkerware": "malware", "translation": "technology", "update": "technology",
	"warez": "piracy", "webhosting": "web_hosting",
}

// CanonicalURLCategory maps known provider aliases to Themis policy IDs. Raw
// unknown values are preserved rather than punctuation-normalized, preventing a
// taxonomy migration from silently changing custom provider matching.
func CanonicalURLCategory(value string) string {
	raw := strings.ToLower(strings.TrimSpace(value))
	if raw == "" {
		return ""
	}
	normalized := strings.Trim(urlCategorySeparator.ReplaceAllString(raw, "_"), "_")
	if canonical, ok := canonicalURLCategoryAliases[normalized]; ok {
		return canonical
	}
	return raw
}

func canonicalURLCategories(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]bool)
	for _, value := range values {
		canonical := CanonicalURLCategory(value)
		if canonical != "" && !seen[canonical] {
			seen[canonical] = true
			result = append(result, canonical)
		}
	}
	return result
}
