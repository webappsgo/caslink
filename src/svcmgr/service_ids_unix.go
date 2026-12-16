//go:build !windows

package svcmgr

// The service account uses an unused, non-reserved UID/GID from the approved
// system-account range on Unix-like platforms.
const (
	safeIDTop    = 899
	safeIDBottom = 200
)

var reservedIDs = map[int]bool{
	65534: true,
	999:   true, 998: true, 997: true, 996: true, 995: true,
	994: true, 993: true, 992: true, 991: true, 990: true,
	989: true, 988: true, 987: true, 986: true, 985: true,
	984: true, 983: true, 982: true, 981: true, 980: true,
	101: true, 102: true, 103: true, 104: true, 105: true,
	106: true, 107: true, 108: true, 109: true, 110: true,
	170: true, 171: true, 172: true, 173: true, 174: true,
	175: true, 176: true, 177: true, 178: true, 179: true,
}
