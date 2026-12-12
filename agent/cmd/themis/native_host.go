package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

const maxNativeFrameBytes = 1 << 20

func nativeHostCommand(executable string, args []string) []string {
	if strings.EqualFold(filepath.Base(executable), "themis-native-host.exe") {
		// Chrome supplies the extension origin and --parent-window after launch.
		// The alias owns native-host mode, so those launcher arguments are not commands.
		return []string{"native-host"}
	}
	return args
}

func readNativeFrame(reader io.Reader, maximum uint32) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(header[:])
	if size == 0 || (maximum > 0 && size > maximum) {
		return nil, fmt.Errorf("invalid native frame size")
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(reader, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeNativeFrame(writer io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > maxNativeFrameBytes {
		return fmt.Errorf("invalid native response size")
	}
	if err := binary.Write(writer, binary.LittleEndian, uint32(len(payload))); err != nil {
		return err
	}
	_, err := writer.Write(payload)
	return err
}

func serveNativeHost(args []string) error {
	flags := flag.NewFlagSet("native-host", flag.ContinueOnError)
	defaultConfig := defaultNativeHostConfigPath()
	configPath := flags.String("config", defaultConfig, "Per-user native host configuration")
	listen := flags.String("listen", "127.0.0.1:8765", "Loopback observation API")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("native-host accepts no positional arguments")
	}
	config, err := readNativeHostConfig(*configPath)
	if err != nil {
		return err
	}
	if config.Listen != *listen {
		return fmt.Errorf("native host listen address does not match configuration")
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil},
		Timeout:   30 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	input := bufio.NewReader(os.Stdin)
	output := bufio.NewWriter(os.Stdout)
	for {
		payload, err := readNativeFrame(input, maxNativeFrameBytes)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		response := forwardNativeMessage(client, *listen, config.APIToken, payload)
		if err := writeNativeFrame(output, response); err != nil {
			return err
		}
		if err := output.Flush(); err != nil {
			return err
		}
	}
}

func forwardNativeMessage(client *http.Client, listen, token string, payload []byte) []byte {
	var message browserproto.Message
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	response := browserproto.Response{SchemaVersion: 1, Status: browserproto.StatusIncomplete, ReasonCode: "invalid_stream"}
	if err := decoder.Decode(&message); err != nil {
		response.Status = browserproto.StatusIncomplete
		data, _ := json.Marshal(response)
		return data
	}
	response.AttemptID, response.ArtifactID = message.AttemptID, message.ArtifactID
	if err := browserproto.ValidateMessage(message); err != nil {
		data, _ := json.Marshal(response)
		return data
	}
	endpoint := "http://" + listen + "/v1/browser/observations"
	request, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		data, _ := json.Marshal(response)
		return data
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	httpResponse, err := client.Do(request)
	if err != nil {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		data, _ := json.Marshal(response)
		return data
	}
	defer httpResponse.Body.Close()
	data, err := io.ReadAll(io.LimitReader(httpResponse.Body, maxNativeFrameBytes+1))
	if err != nil || len(data) > maxNativeFrameBytes || httpResponse.StatusCode != http.StatusOK {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		if httpResponse.StatusCode == http.StatusServiceUnavailable {
			response.ReasonCode = "agent_paused"
		}
		data, _ := json.Marshal(response)
		return data
	}
	return data
}
