//go:build windows

package gateway

import (
	"fmt"

	"golang.org/x/sys/windows"
)

type coordinatorFileLock struct {
	handle     windows.Handle
	overlapped windows.Overlapped
}

func acquireCoordinatorFileLock(path string) (*coordinatorFileLock, error) {
	pathPointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(
		pathPointer,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	lock := &coordinatorFileLock{handle: handle}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("inspect cluster lock file: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("cluster lock file is a reparse point")
	}
	if err := windows.LockFileEx(
		handle, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &lock.overlapped,
	); err != nil {
		_ = windows.CloseHandle(handle)
		return nil, fmt.Errorf("acquire cluster state lock: %w", err)
	}
	return lock, nil
}

func (l *coordinatorFileLock) Close() error {
	unlockErr := windows.UnlockFileEx(l.handle, 0, 1, 0, &l.overlapped)
	closeErr := windows.CloseHandle(l.handle)
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

func replaceCoordinatorFile(source, target string) error {
	from, err := windows.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(
		from,
		to,
		windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH,
	)
}
