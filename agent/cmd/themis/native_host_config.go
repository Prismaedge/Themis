package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type nativeHostConfig struct {
	Listen   string `json:"listen"`
	APIToken string `json:"api_token"`
}

func parseNativeHostConfig(data []byte) (nativeHostConfig, error) {
	var config nativeHostConfig
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return nativeHostConfig{}, fmt.Errorf("invalid native host config")
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nativeHostConfig{}, err
	}
	host, port, err := net.SplitHostPort(config.Listen)
	if err != nil {
		return nativeHostConfig{}, fmt.Errorf("invalid native host listen address")
	}
	ip := net.ParseIP(host)
	portNumber, portErr := strconv.Atoi(port)
	if ip == nil || !ip.IsLoopback() || portErr != nil || portNumber < 1 || portNumber > 65535 {
		return nativeHostConfig{}, fmt.Errorf("native host requires loopback")
	}
	if len(config.APIToken) < 16 || len(config.APIToken) > 256 || strings.TrimSpace(config.APIToken) != config.APIToken {
		return nativeHostConfig{}, fmt.Errorf("invalid native host token")
	}
	return config, nil
}

func nativeHostConfigCandidates(executable, localAppData string) []string {
	return []string{
		filepath.Join(filepath.Dir(executable), "config", "browser-sensor.json"),
		filepath.Join(localAppData, "Themis", "browser-sensor.json"),
	}
}

func defaultNativeHostConfigPath() string {
	executable, err := os.Executable()
	if err == nil {
		for _, candidate := range nativeHostConfigCandidates(executable, os.Getenv("LOCALAPPDATA")) {
			if info, statErr := os.Stat(candidate); statErr == nil && !info.IsDir() {
				return candidate
			}
		}
	}
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "Themis", "browser-sensor.json")
}

func readNativeHostConfig(path string) (nativeHostConfig, error) {
	file, err := os.Open(path)
	if err != nil {
		return nativeHostConfig{}, fmt.Errorf("native host config unavailable")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return nativeHostConfig{}, fmt.Errorf("invalid native host config size")
	}
	return parseNativeHostConfig(data)
}
