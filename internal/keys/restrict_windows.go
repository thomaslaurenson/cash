//go:build windows

package keys

import "golang.org/x/sys/windows"

// restrict replaces the file's access list with one entry giving the current
// user full control, and stops it inheriting any from its directory.
//
// Unix permission bits are ignored on Windows, so a file created in a
// directory that other accounts can read inherits their access, and Windows
// OpenSSH then refuses to use the key. The protected flag is what drops the
// inherited entries; adding an entry for the user without it would leave them.
func restrict(path string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
