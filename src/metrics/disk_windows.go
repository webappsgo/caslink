//go:build windows

package metrics

import "golang.org/x/sys/windows"

// diskCapacity returns total and free bytes for the filesystem containing path.
func diskCapacity(path string) (total, free uint64, err error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	var freeBytes, totalBytes, totalFreeBytes uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &freeBytes, &totalBytes, &totalFreeBytes); err != nil {
		return 0, 0, err
	}
	return totalBytes, freeBytes, nil
}

func diskVolumeID(path string) (string, error) {
	input, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	var mountPoint [windows.MAX_PATH]uint16
	if err := windows.GetVolumePathName(input, &mountPoint[0], uint32(len(mountPoint))); err != nil {
		return "", err
	}
	var volumeName [windows.MAX_PATH]uint16
	if err := windows.GetVolumeNameForVolumeMountPoint(&mountPoint[0], &volumeName[0], uint32(len(volumeName))); err != nil {
		return "", err
	}
	return windows.UTF16ToString(volumeName[:]), nil
}
