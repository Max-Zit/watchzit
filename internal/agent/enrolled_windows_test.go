package agent

import (
	"testing"

	"golang.org/x/sys/windows/registry"
)

// The mark goes also when the key has a key of the installer below it.
func TestEnrolledMarkRemoved(t *testing.T) {
	const path = `Software\WatchZit Agent Test`
	root := registry.Key(registry.CURRENT_USER)
	clean := func() {
		_ = registry.DeleteKey(root, path+`\Install`)
		_ = registry.DeleteKey(root, path)
	}
	clean()
	t.Cleanup(clean)
	marked := func() bool {
		k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			return false
		}
		defer k.Close()
		v, _, err := k.GetStringValue("Enrolled")
		return err == nil && v == "1"
	}
	setEnrolledMark(root, path, true)
	k, _, err := registry.CreateKey(root, path+`\Install`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	_ = k.Close()
	if !marked() {
		t.Fatal("not marked")
	}
	setEnrolledMark(root, path, false)
	if marked() {
		t.Fatal("still marked as enrolled")
	}
	setEnrolledMark(root, path, false) // again, nothing there
}
