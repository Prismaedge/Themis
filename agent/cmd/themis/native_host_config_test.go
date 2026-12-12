package main

import "testing"

func TestNativeConfigContainsOnlyLoopbackAndToken(t *testing.T) {
	config, err := parseNativeHostConfig([]byte(`{"listen":"127.0.0.1:8765","api_token":"local-token-1234"}`))
	if err != nil {
		t.Fatal(err)
	}
	if config.Listen != "127.0.0.1:8765" || config.APIToken != "local-token-1234" {
		t.Fatalf("config=%+v", config)
	}
	if _, err := parseNativeHostConfig([]byte(`{"listen":"10.128.1.93:8765","api_token":"local-token-1234"}`)); err == nil {
		t.Fatal("remote listener accepted")
	}
}

func TestNativeConfigRejectsNonNumericPort(t *testing.T) {
	if _, err := parseNativeHostConfig([]byte(`{"listen":"127.0.0.1:https","api_token":"local-token-1234"}`)); err == nil {
		t.Fatal("non-numeric port accepted")
	}
}

func TestNativeHostConfigCandidatesPreferExecutableLocalConfig(t *testing.T) {
	candidates := nativeHostConfigCandidates(`C:\fixture\themis-native-host.exe`, `C:\Users\fixture\AppData\Local`)
	if len(candidates) != 2 || candidates[0] != `C:\fixture\config\browser-sensor.json` {
		t.Fatalf("candidates=%v", candidates)
	}
	if candidates[1] != `C:\Users\fixture\AppData\Local\Themis\browser-sensor.json` {
		t.Fatalf("fallback=%q", candidates[1])
	}
}
