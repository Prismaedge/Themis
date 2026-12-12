//go:build windows

package clipboard

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/google/uuid"
	"golang.org/x/sys/windows"
)

const (
	wmClipboardUpdate = 0x031d
	wmQuit            = 0x0012
	cfUnicodeText     = 13
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	registerClassEx   = user32.NewProc("RegisterClassExW")
	createWindowEx    = user32.NewProc("CreateWindowExW")
	destroyWindow     = user32.NewProc("DestroyWindow")
	unregisterClass   = user32.NewProc("UnregisterClassW")
	defWindowProc     = user32.NewProc("DefWindowProcW")
	addListener       = user32.NewProc("AddClipboardFormatListener")
	removeListener    = user32.NewProc("RemoveClipboardFormatListener")
	postMessage       = user32.NewProc("PostMessageW")
	getMessage        = user32.NewProc("GetMessageW")
	translateMessage  = user32.NewProc("TranslateMessage")
	dispatchMessage   = user32.NewProc("DispatchMessageW")
	openClipboard     = user32.NewProc("OpenClipboard")
	closeClipboard    = user32.NewProc("CloseClipboard")
	isFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	getClipboardData  = user32.NewProc("GetClipboardData")
	getModuleHandle   = kernel32.NewProc("GetModuleHandleW")
	globalLock        = kernel32.NewProc("GlobalLock")
	globalUnlock      = kernel32.NewProc("GlobalUnlock")
	globalSize        = kernel32.NewProc("GlobalSize")
)

type nativeClipboardState struct {
	hwnd            windows.HWND
	className       string
	callback        uintptr
	classRegistered bool
	listening       bool
}

type wndClassEx struct {
	Size        uint32
	Style       uint32
	WndProc     uintptr
	ClassExtra  int32
	WindowExtra int32
	Instance    uintptr
	Icon        windows.Handle
	Cursor      windows.Handle
	Background  windows.Handle
	MenuName    *uint16
	ClassName   *uint16
	IconSmall   windows.Handle
}

type nativePoint struct {
	X int32
	Y int32
}

type nativeMessage struct {
	Hwnd    windows.HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Point   nativePoint
	Private uint32
}

var nativeSensors sync.Map

func nativeWindowProc(hwnd windows.HWND, message uint32, wParam, lParam uintptr) uintptr {
	if message == wmClipboardUpdate {
		if value, ok := nativeSensors.Load(hwnd); ok {
			sensor := value.(*Sensor)
			select {
			case sensor.updates <- struct{}{}:
			default:
			}
		}
		return 0
	}
	result, _, _ := defWindowProc.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return result
}

func (s *Sensor) initializeNative() error {
	className := "ThemisClipboard_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	classNamePointer, _ := windows.UTF16PtrFromString(className)
	callback := windows.NewCallback(nativeWindowProc)
	instance, _, _ := getModuleHandle.Call(0)
	state := &nativeClipboardState{className: className, callback: callback}
	class := wndClassEx{Size: uint32(unsafe.Sizeof(wndClassEx{})), WndProc: callback, Instance: uintptr(instance), ClassName: classNamePointer}
	registered, _, _ := registerClassEx.Call(uintptr(unsafe.Pointer(&class)))
	if registered == 0 {
		return fmt.Errorf("clipboard window class registration failed")
	}
	state.classRegistered = true
	hwnd, _, _ := createWindowEx.Call(
		0, uintptr(unsafe.Pointer(classNamePointer)), 0, 0, 0, 0, 0, 0,
		^uintptr(2), 0, instance, 0,
	)
	if hwnd == 0 {
		unregisterClass.Call(instance, uintptr(unsafe.Pointer(classNamePointer)))
		return fmt.Errorf("clipboard message window creation failed")
	}
	state.hwnd = windows.HWND(hwnd)
	s.native = state
	nativeSensors.Store(state.hwnd, s)
	listening, _, _ := addListener.Call(hwnd)
	if listening == 0 {
		s.cleanupNative()
		return fmt.Errorf("clipboard listener registration failed")
	}
	state.listening = true
	close(s.ready)
	return nil
}

func (s *Sensor) closeNative() {
	if s.native != nil && s.native.hwnd != 0 {
		postMessage.Call(uintptr(s.native.hwnd), wmQuit, 0, 0)
	}
}

func (s *Sensor) cleanupNative() {
	state := s.native
	if state == nil {
		return
	}
	if state.listening {
		removeListener.Call(uintptr(state.hwnd))
		state.listening = false
	}
	nativeSensors.Delete(state.hwnd)
	if state.hwnd != 0 {
		destroyWindow.Call(uintptr(state.hwnd))
		state.hwnd = 0
	}
	if state.classRegistered {
		instance, _, _ := getModuleHandle.Call(0)
		className, _ := windows.UTF16PtrFromString(state.className)
		unregisterClass.Call(instance, uintptr(unsafe.Pointer(className)))
		state.classRegistered = false
	}
}

func (s *Sensor) runNative(ctx context.Context, sink themis.ActivitySink) error {
	if err := s.initializeNative(); err != nil {
		return err
	}
	defer s.cleanupNative()
	go s.consume(ctx, sink)
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			s.closeNative()
		case <-watchDone:
		}
	}()
	defer func() {
		s.mu.Lock()
		cancel := s.cancel
		s.mu.Unlock()
		if cancel != nil {
			cancel()
		}
	}()
	for {
		var message nativeMessage
		result, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if result == 0 {
			return nil
		}
		if int32(result) == -1 {
			return fmt.Errorf("clipboard message loop failed")
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&message)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&message)))
	}
}

func (s *Sensor) consume(ctx context.Context, sink themis.ActivitySink) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.updates:
			text, err := readClipboardText(s.config.MaxTextBytes)
			if err != nil {
				s.emitFailure(ctx, sink, err.Error())
				continue
			}
			_ = s.emitText(ctx, sink, text)
		}
	}
}

func (s *Sensor) emitFailure(ctx context.Context, sink themis.ActivitySink, reason string) {
	activity := themis.NewActivity(themis.ChannelClipboard, themis.ActionCopy)
	activity.EndpointID = s.config.EndpointID
	activity.EndpointUser = s.config.EndpointUser
	activity.Process = themis.ProcessIdentity{Name: s.config.ProcessName, PID: s.config.ProcessID}
	activity.Destination = themis.Destination{Service: "local clipboard"}
	activity.Inspection = &themis.InspectionEvidence{Status: "unavailable", ReasonCode: reason}
	_ = sink.Emit(ctx, activity, nil)
}

func readClipboardText(maxBytes int) (string, error) {
	opened, _, _ := openClipboard.Call(0)
	if opened == 0 {
		return "", fmt.Errorf("unavailable")
	}
	defer closeClipboard.Call()
	available, _, _ := isFormatAvailable.Call(cfUnicodeText)
	if available == 0 {
		return "", fmt.Errorf("unsupported")
	}
	handle, _, _ := getClipboardData.Call(cfUnicodeText)
	if handle == 0 {
		return "", fmt.Errorf("unavailable")
	}
	size, _, _ := globalSize.Call(handle)
	if size == 0 || size > uintptr(maxBytes)+2 {
		return "", fmt.Errorf("over_budget")
	}
	pointer, _, _ := globalLock.Call(handle)
	if pointer == 0 {
		return "", fmt.Errorf("unavailable")
	}
	defer globalUnlock.Call(handle)
	if size%2 != 0 {
		return "", fmt.Errorf("unsupported")
	}
	units := make([]uint16, int(size/2))
	if len(units) == 0 {
		return "", fmt.Errorf("unavailable")
	}
	var bytesRead uintptr
	if err := windows.ReadProcessMemory(windows.CurrentProcess(), pointer, (*byte)(unsafe.Pointer(&units[0])), size, &bytesRead); err != nil {
		return "", fmt.Errorf("unavailable")
	}
	if bytesRead > uintptr(len(units)*2) {
		return "", fmt.Errorf("over_budget")
	}
	length := 0
	for length < len(units) && units[length] != 0 {
		length++
	}
	return windows.UTF16ToString(units[:length]), nil
}
