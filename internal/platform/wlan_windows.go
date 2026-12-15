package platform

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	// NewLazySystemDLL loads only from the system directory.
	wlanapi      = windows.NewLazySystemDLL("wlanapi.dll")
	wlanOpen     = wlanapi.NewProc("WlanOpenHandle")
	wlanClose    = wlanapi.NewProc("WlanCloseHandle")
	wlanEnum     = wlanapi.NewProc("WlanEnumInterfaces")
	wlanQuery    = wlanapi.NewProc("WlanQueryInterface")
	wlanBSSList  = wlanapi.NewProc("WlanGetNetworkBssList")
	wlanFreeProc = wlanapi.NewProc("WlanFreeMemory")
)

// wirelessAdapter returns the GUID of the adapter called name, if it is Wi-Fi.
func wirelessAdapter(name string) (windows.GUID, error) {
	size := uint32(16 << 10)
	for range 3 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_DNS_SERVER, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return windows.GUID{}, err
		}
		for a := first; a != nil; a = a.Next {
			if a.IfType == windows.IF_TYPE_IEEE80211 && strings.EqualFold(windows.UTF16PtrToString(a.FriendlyName), name) {
				return windows.GUIDFromString(windows.BytePtrToString(a.AdapterName))
			}
		}
		break
	}
	return windows.GUID{}, ErrUnsupported
}

// wlanRead returns the current connection and the cached scan of one adapter,
// straight from the WLAN API, so no translated text is involved. Windows 11 may
// refuse without location permission.
func wlanRead(iface string) (WiFiInfo, error) {
	for _, p := range []*windows.LazyProc{wlanOpen, wlanClose, wlanEnum, wlanQuery, wlanBSSList, wlanFreeProc} {
		if err := p.Find(); err != nil {
			return WiFiInfo{}, err
		}
	}
	var version uint32
	var handle uintptr
	if r, _, _ := wlanOpen.Call(2, 0, uintptr(unsafe.Pointer(&version)), uintptr(unsafe.Pointer(&handle))); r != 0 {
		return WiFiInfo{}, fmt.Errorf("WlanOpenHandle: error %d", r)
	}
	defer wlanClose.Call(handle, 0)

	guid, err := wirelessAdapter(iface)
	if err != nil {
		// Connected by cable: use the first wireless adapter for the scan.
		var list unsafe.Pointer // WLAN_INTERFACE_INFO_LIST
		if r, _, _ := wlanEnum.Call(handle, 0, uintptr(unsafe.Pointer(&list))); r != 0 || list == nil {
			return WiFiInfo{}, err
		}
		defer wlanFreeProc.Call(uintptr(list))
		if *(*uint32)(list) == 0 {
			return WiFiInfo{}, err
		}
		guid = *(*windows.GUID)(unsafe.Add(list, 8))
	}

	var conn *wlanConnection
	var size uint32
	var data unsafe.Pointer
	const currentConnection = 7 // wlan_intf_opcode_current_connection
	if r, _, _ := wlanQuery.Call(handle, uintptr(unsafe.Pointer(&guid)), currentConnection, 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&data)), 0); r == 0 && data != nil {
		if c, ok := parseWLANConnection(unsafe.Slice((*byte)(data), min(size, 4096))); ok {
			conn = &c
		}
		wlanFreeProc.Call(uintptr(data))
	}

	var list unsafe.Pointer // WLAN_BSS_LIST
	var nearby []Network
	// Any SSID, any BSS type, security flag ignored.
	r, _, _ := wlanBSSList.Call(handle, uintptr(unsafe.Pointer(&guid)), 0, 3, 0, 0, uintptr(unsafe.Pointer(&list)))
	if r == 0 && list != nil {
		n := binary.LittleEndian.Uint32(unsafe.Slice((*byte)(list), 4))
		if n >= 8 && n <= 4<<20 {
			nearby = parseBSSList(unsafe.Slice((*byte)(list), n))
		}
		wlanFreeProc.Call(uintptr(list))
	}
	if conn == nil && r != 0 {
		return WiFiInfo{}, fmt.Errorf("the WLAN service refused the query (error %d); allow location access", r)
	}
	return wlanWiFi(conn, nearby), nil
}
