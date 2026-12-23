//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

var adv = syscall.NewLazyDLL("advapi32.dll")
var kernel = syscall.NewLazyDLL("kernel32.dll")
var getSecurity = adv.NewProc("GetNamedSecurityInfoW")
var aclInfo = adv.NewProc("GetAclInformation")
var getAce = adv.NewProc("GetAce")
var getToken = adv.NewProc("GetTokenInformation")
var localFree = kernel.NewProc("LocalFree")

type aclSize struct{ count, inUse, free uint32 }
type aceHead struct {
	kind, flags uint8
	size        uint16
}

func trusted() (map[string]bool, error) {
	t, e := syscall.OpenCurrentProcessToken()
	if e != nil {
		return nil, e
	}
	defer t.Close()
	var elevation, received uint32
	ok, _, _ := getToken.Call(uintptr(t), 20, uintptr(unsafe.Pointer(&elevation)), 4, uintptr(unsafe.Pointer(&received)))
	if ok == 0 || elevation != 0 {
		return nil, errors.New("normal user required")
	}
	u, e := t.GetTokenUser()
	if e != nil {
		return nil, e
	}
	sid, e := u.User.Sid.String()
	if e != nil {
		return nil, e
	}
	return map[string]bool{sid: true, "S-1-5-18": true, "S-1-5-32-544": true}, nil
}
func acl(p string, strict, volume bool, ids map[string]bool) error {
	name, e := syscall.UTF16PtrFromString(p)
	if e != nil {
		return e
	}
	attr, e := syscall.GetFileAttributes(name)
	if e != nil || attr&0x400 != 0 {
		return errors.New("reparse")
	}
	var owner, dacl, sd uintptr
	ret, _, _ := getSecurity.Call(uintptr(unsafe.Pointer(name)), 1, 5, uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)))
	if sd != 0 {
		defer localFree.Call(sd)
	}
	if ret != 0 || sd == 0 || owner == 0 || dacl == 0 {
		return errors.New("security descriptor")
	}
	own, e := (*syscall.SID)(unsafe.Pointer(owner)).String()
	if e != nil || !ids[own] {
		return errors.New("owner")
	}
	var info aclSize
	ok, _, _ := aclInfo.Call(dacl, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 2)
	if ok == 0 || info.count > 1024 {
		return errors.New("acl")
	}
	var mask uint32 = 0x500d0156
	if volume {
		mask = 0x500c0040
	}
	if strict {
		mask = 0xffffffff
	}
	for i := uint32(0); i < info.count; i++ {
		var ace uintptr
		ok, _, _ := getAce.Call(dacl, uintptr(i), uintptr(unsafe.Pointer(&ace)))
		if ok == 0 || ace == 0 {
			return errors.New("ace")
		}
		h := (*aceHead)(unsafe.Pointer(ace))
		if h.flags&8 != 0 {
			continue
		}
		if h.kind == 1 {
			continue
		}
		if h.kind != 0 || h.size < 16 {
			return errors.New("unsupported ace")
		}
		access := *(*uint32)(unsafe.Pointer(ace + 4))
		sid, e := (*syscall.SID)(unsafe.Pointer(ace + 8)).String()
		if e != nil || (!ids[sid] && access&mask != 0) {
			return errors.New("untrusted ACL")
		}
	}
	return nil
}
func privateDirectory(p string) error {
	ids, e := trusted()
	if e != nil {
		return e
	}
	last := true
	for {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("directory")
		}
		q := filepath.Dir(p)
		if e = acl(p, last, q == p, ids); e != nil {
			return e
		}
		if q == p {
			break
		}
		p = q
		last = false
	}
	return nil
}
func privateFile(p string) error {
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() {
		return errors.New("file")
	}
	ids, e := trusted()
	if e != nil {
		return e
	}
	if e = acl(p, true, false, ids); e != nil {
		return e
	}
	return privateDirectory(filepath.Dir(p))
}
