//go:build windows

package usb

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
	wmDeviceChange            = 0x0219
	wmQuit                    = 0x0012
	dbtDeviceArrival          = 0x8000
	dbtDeviceRemoveComplete   = 0x8004
	dbtDevTypeDeviceInterface = 0x00000005
	deviceNotifyWindowHandle  = 0x00000000
	maxDeviceBroadcastBytes   = 4096
)

var usbDeviceInterfaceGUID = windows.GUID{
	Data1: 0xa5dcbf10,
	Data2: 0x6530,
	Data3: 0x11d2,
	Data4: [8]byte{0x90, 0x1f, 0x00, 0xc0, 0x4f, 0xb9, 0x51, 0xed},
}

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	registerClassEx              = user32.NewProc("RegisterClassExW")
	createWindowEx               = user32.NewProc("CreateWindowExW")
	destroyWindow                = user32.NewProc("DestroyWindow")
	unregisterClass              = user32.NewProc("UnregisterClassW")
	defWindowProc                = user32.NewProc("DefWindowProcW")
	postMessage                  = user32.NewProc("PostMessageW")
	getMessage                   = user32.NewProc("GetMessageW")
	translateMessage             = user32.NewProc("TranslateMessage")
	dispatchMessage              = user32.NewProc("DispatchMessageW")
	registerDeviceNotification   = user32.NewProc("RegisterDeviceNotificationW")
	unregisterDeviceNotification = user32.NewProc("UnregisterDeviceNotification")
	getModuleHandle              = kernel32.NewProc("GetModuleHandleW")
)

type nativeUSBState struct {
	hwnd            windows.HWND
	className       string
	callback        uintptr
	classRegistered bool
	notification    windows.Handle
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

type devBroadcastHeader struct {
	Size       uint32
	DeviceType uint32
	Reserved   uint32
}

type devBroadcastDeviceInterface struct {
	Size       uint32
	DeviceType uint32
	Reserved   uint32
	ClassGUID  windows.GUID
	Name       [1]uint16
}

var nativeSensors sync.Map

func nativeWindowProc(hwnd windows.HWND, message uint32, wParam uintptr, lParam unsafe.Pointer) uintptr {
	if message == wmDeviceChange {
		if event, ok := parseDeviceEvent(wParam, lParam); ok {
			if value, exists := nativeSensors.Load(hwnd); exists {
				sensor := value.(*Sensor)
				select {
				case sensor.events <- event:
				default:
					sensor.emitFailure(context.Background(), nil, event.action, "device_event_queue_full")
				}
			}
		}
		return 0
	}
	result, _, _ := defWindowProc.Call(uintptr(hwnd), uintptr(message), wParam, uintptr(lParam))
	return result
}

func parseDeviceEvent(wParam uintptr, lParam unsafe.Pointer) (deviceEvent, bool) {
	action := ""
	switch wParam {
	case dbtDeviceArrival:
		action = deviceConnect
	case dbtDeviceRemoveComplete:
		action = deviceDisconnect
	default:
		return deviceEvent{}, false
	}
	if lParam == nil {
		return deviceEvent{}, false
	}
	header := (*devBroadcastHeader)(lParam)
	if header.Size < uint32(unsafe.Offsetof(devBroadcastDeviceInterface{}.Name))+2 || header.Size > maxDeviceBroadcastBytes || header.DeviceType != dbtDevTypeDeviceInterface {
		return deviceEvent{}, false
	}
	device := (*devBroadcastDeviceInterface)(lParam)
	if device.ClassGUID != usbDeviceInterfaceGUID {
		return deviceEvent{}, false
	}
	nameOffset := unsafe.Offsetof(device.Name)
	unitCount := (int(header.Size) - int(nameOffset)) / 2
	if unitCount <= 0 {
		return deviceEvent{}, false
	}
	units := unsafe.Slice((*uint16)(unsafe.Add(lParam, nameOffset)), unitCount)
	length := 0
	for length < len(units) && units[length] != 0 {
		length++
	}
	if length == 0 || length == len(units) {
		return deviceEvent{}, false
	}
	return deviceEvent{action: action, path: windows.UTF16ToString(units[:length])}, true
}

func (s *Sensor) initializeNative() error {
	className := "ThemisUSB_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	classNamePointer, _ := windows.UTF16PtrFromString(className)
	callback := windows.NewCallback(nativeWindowProc)
	instance, _, _ := getModuleHandle.Call(0)
	state := &nativeUSBState{className: className, callback: callback}
	class := wndClassEx{Size: uint32(unsafe.Sizeof(wndClassEx{})), WndProc: callback, Instance: uintptr(instance), ClassName: classNamePointer}
	registered, _, _ := registerClassEx.Call(uintptr(unsafe.Pointer(&class)))
	if registered == 0 {
		return fmt.Errorf("USB window class registration failed")
	}
	state.classRegistered = true
	hwnd, _, _ := createWindowEx.Call(
		0, uintptr(unsafe.Pointer(classNamePointer)), 0, 0, 0, 0, 0, 0,
		^uintptr(2), 0, instance, 0,
	)
	if hwnd == 0 {
		unregisterClass.Call(instance, uintptr(unsafe.Pointer(classNamePointer)))
		return fmt.Errorf("USB message window creation failed")
	}
	state.hwnd = windows.HWND(hwnd)
	s.native = state
	nativeSensors.Store(state.hwnd, s)
	filter := devBroadcastDeviceInterface{Size: uint32(unsafe.Sizeof(devBroadcastDeviceInterface{})), DeviceType: dbtDevTypeDeviceInterface, ClassGUID: usbDeviceInterfaceGUID}
	notification, _, _ := registerDeviceNotification.Call(hwnd, uintptr(unsafe.Pointer(&filter)), deviceNotifyWindowHandle)
	if notification == 0 {
		s.cleanupNative()
		return fmt.Errorf("USB device notification registration failed")
	}
	state.notification = windows.Handle(notification)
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
	if state.notification != 0 {
		unregisterDeviceNotification.Call(uintptr(state.notification))
		state.notification = 0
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
	for {
		var message nativeMessage
		result, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&message)), 0, 0, 0)
		if result == 0 {
			return nil
		}
		if int32(result) == -1 {
			return fmt.Errorf("USB message loop failed")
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
		case event := <-s.events:
			if err := s.handleDeviceEvent(ctx, sink, event.action, event.path); err != nil {
				s.emitFailure(ctx, sink, event.action, "device_event_unavailable")
			}
		}
	}
}

func (s *Sensor) emitFailure(ctx context.Context, sink themis.ActivitySink, action, reason string) {
	if sink == nil {
		return
	}
	activityAction := themis.ActionConnect
	if action == deviceDisconnect {
		activityAction = themis.ActionDisconnect
	}
	activity := themis.NewActivity(themis.ChannelUSB, activityAction)
	activity.EndpointID = s.config.EndpointID
	activity.EndpointUser = s.config.EndpointUser
	activity.Process = themis.ProcessIdentity{Name: s.config.ProcessName, PID: s.config.ProcessID}
	activity.Destination = themis.Destination{DeviceClass: "usb"}
	activity.Inspection = &themis.InspectionEvidence{Status: "unavailable", ReasonCode: reason}
	_ = sink.Emit(ctx, activity, nil)
}
