package platform

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	// NewLazySystemDLL loads only from the system directory.
	wlanapi      = windows.NewLazySystemDLL("wlanapi.dll")
	wlanOpen     = wlanapi.NewProc("WlanOpenHandle")
	wlanClose    = wlanapi.NewProc("WlanCloseHandle")
	wlanEnum     = wlanapi.NewProc("WlanEnumInterfaces")
	wlanBSSList  = wlanapi.NewProc("WlanGetNetworkBssList")
	wlanFreeProc = wlanapi.NewProc("WlanFreeMemory")
)

// bssList reads what every access point in range advertises. It only reads the
// cache of the last scan. Any failure (no adapter, or Windows 11 refusing
// without location permission) yields no entries: WPS stays unknown.
func bssList() map[string]bssSecurity {
	out := map[string]bssSecurity{}
	for _, p := range []*windows.LazyProc{wlanOpen, wlanClose, wlanEnum, wlanBSSList, wlanFreeProc} {
		if p.Find() != nil {
			return out
		}
	}
	var version uint32
	var handle uintptr
	if r, _, _ := wlanOpen.Call(2, 0, uintptr(unsafe.Pointer(&version)), uintptr(unsafe.Pointer(&handle))); r != 0 {
		return out
	}
	defer wlanClose.Call(handle, 0)

	var ifaces unsafe.Pointer // WLAN_INTERFACE_INFO_LIST
	if r, _, _ := wlanEnum.Call(handle, 0, uintptr(unsafe.Pointer(&ifaces))); r != 0 || ifaces == nil {
		return out
	}
	defer wlanFreeProc.Call(uintptr(ifaces))
	const info = 532 // GUID, 256 UTF-16 units of description, state
	n := int(min(*(*uint32)(ifaces), 16))
	for i := 0; i < n; i++ {
		guid := (*windows.GUID)(unsafe.Add(ifaces, 8+i*info))
		var list unsafe.Pointer // WLAN_BSS_LIST
		// Any SSID, any BSS type, security flag ignored.
		if r, _, _ := wlanBSSList.Call(handle, uintptr(unsafe.Pointer(guid)), 0, 3, 0, 0, uintptr(unsafe.Pointer(&list))); r != 0 || list == nil {
			continue
		}
		size := binary.LittleEndian.Uint32(unsafe.Slice((*byte)(list), 4))
		if size >= 8 && size <= 4<<20 {
			for k, v := range parseBSSList(unsafe.Slice((*byte)(list), size)) {
				out[k] = v
			}
		}
		wlanFreeProc.Call(uintptr(list))
	}
	return out
}
