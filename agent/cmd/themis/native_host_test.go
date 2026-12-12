package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestNativeHostAliasDefaultsToSubcommand(t *testing.T) {
	args := nativeHostCommand("themis-native-host.exe", nil)
	if len(args) != 1 || args[0] != "native-host" {
		t.Fatalf("args=%v", args)
	}
	args = nativeHostCommand("themis-native-host.exe", []string{"chrome-extension://alcjgmlgajjhjiicoaegppghfionlang/", "--parent-window=0"})
	if len(args) != 1 || args[0] != "native-host" {
		t.Fatalf("Chrome launch args=%v", args)
	}
	args = nativeHostCommand("themis-agent.exe", []string{"version"})
	if len(args) != 1 || args[0] != "version" {
		t.Fatalf("args=%v", args)
	}
}

func TestNativeFrameRoundTrip(t *testing.T) {
	var input bytes.Buffer
	payload := []byte(`{"schema_version":1,"type":"abort"}`)
	if err := binary.Write(&input, binary.LittleEndian, uint32(len(payload))); err != nil {
		t.Fatal(err)
	}
	input.Write(payload)
	got, err := readNativeFrame(&input, 1024)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("payload=%q err=%v", got, err)
	}
}
